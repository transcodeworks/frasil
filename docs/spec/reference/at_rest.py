"""What a device keeps at rest (at-rest.md), written from the specification,
independently of any implementation: the sealed device keys and their seal under an
unlock key; the store secret's keys; blinded addresses; the sealed record
and every table's value; the mark and the continuity decision it feeds;
application keys; and held objects, which the application keeps as
plaintext and the device seals again when it serves."""

from __future__ import annotations

import hashlib
import hmac
import json

import events as ev
import history_sigs as hs
import identity
import keygraph as kg
import mldsa
import units
import xwing
from events import cbor, h, is_bytes, is_uint, uncbor
from formats import REVISION, device, example, u32be, u64be
from primitives import (
    SpecError,
    ed25519_public,
    field,
    hkdf,
    sha256,
    xchacha20poly1305_open,
    xchacha20poly1305_seal,
)

# ---------------------------------------------------------------------------
# Labels.

SEAL_KEY_LABEL = b"frasil/at-rest/seal-key/v1"
TAG_KEY_LABEL = b"frasil/at-rest/tag-key/v1"
SCOPE_LABEL = b"frasil/at-rest/scope/v1"
ITEM_LABEL = b"frasil/at-rest/item/v1"
RECORD_LABEL = b"frasil/at-rest/record/v1"
MARK_LABEL = b"frasil/at-rest/mark/v1"
APP_KEY_LABEL = b"frasil/at-rest/app-key/v1"
NEW_LABELS = [SEAL_KEY_LABEL, TAG_KEY_LABEL, SCOPE_LABEL, ITEM_LABEL, RECORD_LABEL, MARK_LABEL,
              APP_KEY_LABEL]

# The sealed device keys' labels (at-rest.md, "Sealed device keys").
SEALED_DEVICE_KEYS = b"frasil/sealed-device-keys/v1"
UNLOCK_KEY_SALT = b"frasil/unlock-key/v1"

NONE = bytes(32)
VERSION = 1

# ---------------------------------------------------------------------------
# Sealed device keys (at-rest.md, "Sealed device keys").

KIND_PASSKEY_UNLOCK = 1
KIND_UNLOCK_KEY = 2
LAYOUT_VERSION = 1
ZERO_PERSON = bytes(32)
HEADER_BYTES = 1 + 1 + 32 + 32
SEEDS = ("identity_seed", "xwing_seed", "mldsa_seed", "store_secret")
PLAINTEXT_BYTES = 1 + 32 * len(SEEDS)                                  # 129
SEALED_DEVICE_KEYS_BYTES = HEADER_BYTES + 24 + PLAINTEXT_BYTES + 16    # 235


def passkey_unlock_key(person_id: bytes, prf_output: bytes) -> bytes:
    """The unlock key a passkey derives for a person (identity.md, the
    passkey member's derivations)."""
    return identity.passkey_keys(person_id, prf_output)["unlock_key"]


def fixture_keys(name: str) -> dict:
    """A vector device's four secrets: crypto.md's fixture seeds from the
    device's identity seed, and a store secret. A real device draws all four
    from its random source."""
    seeds = identity.fixture_keys(device(name).seed)
    return {"identity_seed": seeds["identity_seed"], "xwing_seed": seeds["xwing_seed"],
            "mldsa_seed": seeds["mldsa_seed"],
            "store_secret": example(f"at-rest/{name}/store-secret")}


def public_keys(keys: dict) -> dict:
    """The three public keys the seeds give, their kc and device ID
    (crypto.md, "A device's keys"): what open_device_keys's step 10
    derives."""
    ed = ed25519_public(keys["identity_seed"])
    mldsa_public = mldsa.mldsa_keygen(keys["mldsa_seed"])[0]
    xwing_public = xwing.xwing_public_key(keys["xwing_seed"])
    kc = hs.keys_commitment(mldsa_public, xwing_public)
    return {"identity": ed, "mldsa": mldsa_public, "xwing": xwing_public, "kc": kc,
            "device_id": hs.device_id(ed, kc)}


def keys_device_id(keys: dict) -> bytes:
    return public_keys(keys)["device_id"]


def device_keys_plaintext(keys: dict) -> bytes:
    return bytes([LAYOUT_VERSION]) + b"".join(keys[n] for n in SEEDS)


def parse_device_keys(plaintext: bytes) -> dict:
    if not plaintext:
        raise SpecError("Malformed")
    if plaintext[0] != LAYOUT_VERSION:
        raise SpecError("UnsupportedVersion")
    if len(plaintext) != PLAINTEXT_BYTES:
        raise SpecError("Malformed")
    return {n: plaintext[1 + 32 * i: 33 + 32 * i] for i, n in enumerate(SEEDS)}


def device_sealing_key(kind: int, key: bytes) -> bytes:
    """Kind 1: the passkey's unlock key as it is. Kind 2: a key derived from
    the application's, never the application's key itself."""
    if len(key) != 32:
        raise SpecError("Malformed")
    return key if kind == KIND_PASSKEY_UNLOCK else hkdf(UNLOCK_KEY_SALT, key, SEALED_DEVICE_KEYS)


def device_keys_header(kind: int, device_id: bytes, person_id: bytes) -> bytes:
    return bytes([VERSION, kind]) + device_id + person_id


def seal_device_keys(kind: int, key: bytes, person_id: bytes, keys: dict, nonce: bytes) -> dict:
    if kind not in (KIND_PASSKEY_UNLOCK, KIND_UNLOCK_KEY) or len(person_id) != 32:
        raise SpecError("Malformed")
    if kind == KIND_PASSKEY_UNLOCK and person_id == ZERO_PERSON:
        raise SpecError("Malformed")
    header = device_keys_header(kind, keys_device_id(keys), person_id)
    aad = SEALED_DEVICE_KEYS + header
    plaintext = device_keys_plaintext(keys)
    sk = device_sealing_key(kind, key)
    return {"header": header, "aad": aad, "plaintext": plaintext, "sealing_key": sk,
            "nonce": nonce,
            "blob": header + nonce + xchacha20poly1305_seal(sk, nonce, plaintext, aad)}


def read_device_keys_header(blob: bytes) -> dict:
    """at-rest.md, open_device_keys steps 1 to 3: what anyone reads without
    a key."""
    if len(blob) < 2:
        raise SpecError("Malformed")
    if blob[0] != VERSION:
        raise SpecError("UnsupportedVersion")
    if blob[1] not in (KIND_PASSKEY_UNLOCK, KIND_UNLOCK_KEY) or len(blob) != SEALED_DEVICE_KEYS_BYTES:
        raise SpecError("Malformed")
    person = blob[34:66]
    if blob[1] == KIND_PASSKEY_UNLOCK and person == ZERO_PERSON:
        raise SpecError("Malformed")
    return {"kind": blob[1], "device_id": blob[2:34], "person_id": person}


def open_device_keys(blob: bytes, kind: int, key: bytes, expected_person: bytes | None,
                     expected_device: bytes | None = None) -> dict:
    """at-rest.md, open_device_keys, in order. `expected_person` None skips
    step 5 only so that the vectors can show the AEAD refusing a changed
    header; a client always names it."""
    header = read_device_keys_header(blob)
    if header["kind"] != kind:
        raise SpecError("WrongKeyKind")
    if expected_person is not None and header["person_id"] != expected_person:
        raise SpecError("WrongPerson")
    if expected_device is not None and header["device_id"] != expected_device:
        raise SpecError("WrongDevice")
    plaintext = xchacha20poly1305_open(device_sealing_key(kind, key),
                                       blob[HEADER_BYTES:HEADER_BYTES + 24],
                                       blob[HEADER_BYTES + 24:],
                                       SEALED_DEVICE_KEYS + blob[:HEADER_BYTES])
    keys = parse_device_keys(plaintext)
    # Step 10: the device ID of the three seeds' public keys.
    if keys_device_id(keys) != header["device_id"]:
        raise SpecError("Malformed")
    return keys


# ---------------------------------------------------------------------------
# The store's keys and addresses (at-rest.md, "Keys, addresses and records").

DEVICE, LOG = "device", "log"
DEVICE_SCOPE = bytes(16)
TAG_BYTES = 16
ADDRESS_BYTES = TAG_BYTES + 1 + TAG_BYTES
RECORD_OVERHEAD = 1 + 24 + 16
MIN_RECORD = RECORD_OVERHEAD + 4                                       # 45
SEALED_CHUNK_MIN = 24 + 16

T_HEAD, T_LOG, T_TIMELINE, T_EPOCH, T_NEXT_ENDPOINT = 0x00, 0x01, 0x02, 0x03, 0x04
T_DEPOSIT_KEYS, T_TOKEN, T_DEPOSIT, T_FORGOTTEN = 0x05, 0x06, 0x07, 0x08
T_EXPECTED = 0x09
T_DECLINED = 0x0A
T_NOTICE = 0x0B
T_KEY_SET = 0x0C
# The most conflicts a key_set record keeps, its key 5.
MAX_KEY_SET_CONFLICTS = 8
T_EVENT, T_OBJECT, T_KEY, T_OUTBOX = 0x10, 0x11, 0x12, 0x13
T_ACK, T_LISTING, T_STATE, T_PSEUDONYM = 0x14, 0x15, 0x16, 0x17
T_INVITE, T_CLAIM, T_REPLAY, T_VOUCHED, T_ENDPOINT, T_HOST = 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x20
T_HELD, T_PEERS, T_ANNOUNCED = 0x1D, 0x1E, 0x1F
T_DROPPED = 0x21
T_RETENTION = 0x22
T_WELCOME = 0x23
T_HOLD = 0x24
T_LEAVE = 0x25
T_KEY_SET_WRITTEN = 0x26
TABLES = {
    T_HEAD: ("head", DEVICE), T_LOG: ("log", DEVICE), T_TIMELINE: ("timeline", DEVICE),
    T_EPOCH: ("epoch", DEVICE), T_NEXT_ENDPOINT: ("next_endpoint", DEVICE),
    T_DEPOSIT_KEYS: ("deposit_keys", DEVICE), T_TOKEN: ("token", DEVICE),
    T_DEPOSIT: ("deposit", DEVICE), T_FORGOTTEN: ("forgotten", DEVICE),
    T_EXPECTED: ("expected", DEVICE), T_DECLINED: ("declined", DEVICE),
    T_NOTICE: ("notice", DEVICE), T_KEY_SET: ("key_set", DEVICE),
    T_EVENT: ("event", LOG), T_OBJECT: ("object", LOG), T_KEY: ("key", LOG),
    T_OUTBOX: ("outbox", LOG), T_ACK: ("ack", LOG), T_LISTING: ("listing", LOG),
    T_STATE: ("state", LOG), T_PSEUDONYM: ("pseudonym", LOG), T_INVITE: ("invite", LOG),
    T_CLAIM: ("claim", LOG), T_REPLAY: ("replay", LOG), T_VOUCHED: ("vouched", LOG),
    T_ENDPOINT: ("endpoint", LOG), T_HELD: ("held", LOG), T_PEERS: ("peers", LOG),
    T_ANNOUNCED: ("announced", LOG),
    T_HOST: ("host", LOG), T_DROPPED: ("dropped", LOG),
    T_RETENTION: ("retention", LOG), T_WELCOME: ("welcome", LOG), T_HOLD: ("hold", LOG),
    T_LEAVE: ("leave", LOG), T_KEY_SET_WRITTEN: ("key_set_written", LOG),
}
# Log kinds: a space, a person's device list, a space the device follows
# only to check a welcome (admission.md, "Taking a welcome"), and a space
# whose welcome's checks passed that it holds for its application ("A
# welcome held for the application").
LOG_SPACE, LOG_LIST, LOG_CHECKING, LOG_HELD = 1, 2, 3, 4
K_ROTATION, K_STATE, K_BODY, K_GAP, K_RECORD = 1, 2, 3, 4, 5
# dropped: an event the device held and dropped, or a parent a peer answered
# Missing for (roster.md, "Forgetting, and starting from a checkpoint").
D_HELD, D_MISSING = 1, 2
# retention: an object the device keeps until the application drops it, one
# it caches within its budget, or one it put that no always-on peer is known
# to hold (at-rest.md, "Retention").
R_KEPT, R_CACHED, R_PUT = 1, 2, 3
# How long a device waits, at upkeep, before it asks a peer again whether it
# holds an object the device put, in seconds of the device's timeline by the
# lower estimate.
PUT_OFFER = 1800
# The last read of a cached object is the timeline's T rounded down to this.
READ_STEP = 3600
BODY_DERIVED, BODY_HANDED = 1, 2
S_VALID, S_REFUSED, S_PENDING, S_HELD, S_AWAITING_KEY, S_ALONE = 1, 2, 3, 4, 5, 6
F_VERIFIED, F_PROVISIONAL = 0x01, 0x02
MAX_TIPS = 65536
MAX_ACK_HEADS = 256
MAX_BASE_HEADS = 256
# admission.md: a leave request names 1 to 64 grants, which `state` key 4 keeps.
MAX_LEFT_GRANTS = 64
MAX_HOST_ITEM = 256
# transport.md, "Tickets": a ticket is at most 1,024 bytes of CBOR.
MAX_ENDPOINT_VALUE = 1024
# ext-deposit-tokens.md: the issuing keys a device keeps per peer, the newest;
# a token's length and version; a key list's entries and roles.
MAX_SEEN_KEYS = 64
TOKEN_BYTES = 129
# transport.md, "Mailboxes": the largest mailbox item.
MAX_MAILBOX_ITEM = 262_144
MAX_CHUNK = 1024 * 1024
MAX_CLASS = 64
MAX_SLOT_INDEX = 64
MAX_OBJECT_SIZE = 2 ** 40
# at-rest.md, "Held objects": a held record's token and stamp.
MAX_HELD_TOKEN = 1024
# admission.md, "The welcome": 0 to 8 peer hints of 1 to 512 bytes; a `peers` record keeps
# 1 to 8, and a home peer of the same length.
MAX_PEER_HINTS = 8
MAX_PEER_URL = 512
# The most peers a `welcome` record names as holding its welcome.
MAX_WELCOME_PEERS = 64
# A `leave` record's items: at most 64 administering devices, each item a
# leave request sealed by transport.md's item seal, 1,139 bytes at least
# and 8,192 at most, which a request of 64 grants fits (admission.md, 3.17
# Leave requests).
MAX_LEAVE_ITEMS = 64
MIN_MAILBOX_ITEM = 1_139
MAX_LEAVE_ITEM = 8_192
# The most deposits of a waiting welcome at one peer: the first and three
# repeats (admission.md, "A welcome that waits").
WELCOME_DEPOSITS = 4
# The grants a `forgotten` record names: the most senior grant in force of
# the device and of its person; and the most events of welcomes it
# remembers (admission.md, "The forgotten list").
MAX_FORGOTTEN_GRANTS = 2
MAX_FORGOTTEN_WELCOMED = 16
# A `declined` record (admission.md, "A declined welcome"): one or two
# requests, the device member's and the person's; the devices the items are
# sealed to, as many as a `leave` record keeps items for, each with its
# Ed25519, ML-DSA-65 and X-Wing keys; the outcome of a settled decline.
MAX_DECLINED_REQUESTS = 2
ED25519_KEY, MLDSA65_KEY, XWING_KEY = 32, 1952, 1216
DECLINE_CONFIRMED, DECLINE_UNCONFIRMED = 1, 2
MAX_HELD_STAMP = 64
# A `notice` record (admission.md, "The person's other devices"): the
# grants of the person a decline notice names, as a leave request names
# them.
MAX_NOTICE_GRANTS = 64
# What taking a notice did, a `notice` record's key 5.
NOTICE_FORGOT, NOTICE_LISTED = 1, 2


def hmac256(key: bytes, message: bytes) -> bytes:
    return hmac.new(key, message, hashlib.sha256).digest()


def seal_key(scope_key: bytes) -> bytes:
    return hkdf(NONE, scope_key, SEAL_KEY_LABEL)


def tag_key(scope_key: bytes) -> bytes:
    return hkdf(NONE, scope_key, TAG_KEY_LABEL)


def app_key(scope_key: bytes, purpose: bytes) -> bytes:
    """at-rest.md, "Application keys": a key for the application's own data,
    under the store secret or a log key."""
    return hkdf(NONE, scope_key, APP_KEY_LABEL + field(purpose))


def scope_tag(store_secret: bytes, log_id: bytes | None) -> bytes:
    if log_id is None:
        return DEVICE_SCOPE
    if len(log_id) != 32:
        raise SpecError("Malformed")
    return hmac256(tag_key(store_secret), SCOPE_LABEL + log_id)[:TAG_BYTES]


def item_tag(scope_key: bytes, table: int, item: bytes) -> bytes:
    return hmac256(tag_key(scope_key), ITEM_LABEL + bytes([table]) + field(item))[:TAG_BYTES]


def address(store_secret: bytes, scope_key: bytes, table: int, item: bytes,
            log_id: bytes | None) -> bytes:
    return scope_tag(store_secret, log_id) + bytes([table]) + item_tag(scope_key, table, item)


def record_aad(addr: bytes) -> bytes:
    return RECORD_LABEL + bytes([VERSION]) + addr


def seal_record(scope_key: bytes, addr: bytes, item: bytes, value: bytes, nonce: bytes) -> dict:
    plaintext = field(item) + value
    aad = record_aad(addr)
    return {"plaintext": plaintext, "aad": aad, "nonce": nonce,
            "record": bytes([VERSION]) + nonce + xchacha20poly1305_seal(
                seal_key(scope_key), nonce, plaintext, aad)}


# ---------------------------------------------------------------------------
# Items and values, table by table (at-rest.md, "Tables" and "The head,
# events and keys").


def _set_ok(data: bytes, minimum: int) -> bool:
    try:
        n = data[0]
        ids = [data[1 + 32 * i: 33 + 32 * i] for i in range(n)]
        return len(data) == 1 + 32 * n and n >= minimum and kg.encode_set(ids) == data
    except (IndexError, SpecError):
        return False


def slot_reference_ok(item: bytes) -> bool:
    """peers.md's slot reference, [c, index, maker]: a 32-byte twin
    commitment, an index below 64 and the 32-byte event ID of the event that
    made the administrator slot, in deterministic CBOR."""
    try:
        ref = uncbor(item)
    except SpecError:
        return False
    return (isinstance(ref, list) and len(ref) == 3 and is_bytes(ref[0], 32)
            and is_uint(ref[1]) and ref[1] < MAX_SLOT_INDEX and is_bytes(ref[2], 32))


def slot_reference(commitment: bytes, index: int, maker: bytes) -> bytes:
    return cbor([commitment, index, maker])


def item_ok(table: int, item: bytes) -> bool:
    if table in (T_HEAD, T_TIMELINE, T_EPOCH, T_NEXT_ENDPOINT, T_STATE, T_PEERS, T_HOLD,
                 T_KEY_SET_WRITTEN):
        return item == b""
    if table in (T_LOG, T_EVENT, T_ACK, T_LISTING, T_REPLAY, T_INVITE, T_CLAIM, T_VOUCHED,
                 T_ENDPOINT, T_HELD, T_ANNOUNCED, T_DEPOSIT_KEYS, T_DROPPED,
                 T_RETENTION, T_WELCOME, T_FORGOTTEN, T_EXPECTED, T_DECLINED, T_KEY_SET):
        return len(item) == 32
    if table == T_TOKEN:
        return len(item) == 64
    if table in (T_DEPOSIT, T_LEAVE, T_NOTICE):
        return len(item) == 16
    if table == T_OBJECT:
        return len(item) == 36
    if table == T_OUTBOX:
        return len(item) == 40 and int.from_bytes(item[32:], "big") >= 1
    if table == T_PSEUDONYM:
        return slot_reference_ok(item)
    if table == T_HOST:
        return 1 <= len(item) <= MAX_HOST_ITEM
    if table == T_KEY:
        if not item:
            return False
        kind, rest = item[0], item[1:]
        if kind in (K_ROTATION, K_BODY, K_RECORD):
            return len(rest) == 32
        if kind == K_STATE:
            return _set_ok(rest, 2)
        if kind == K_GAP:
            return len(rest) >= 1 and rest[0] in (1, 2) and _set_ok(rest[1:], 1)
    return False


def _map(value: bytes, allowed: set, required: set) -> dict:
    m = uncbor(value)
    if not isinstance(m, dict) or not set(m) <= allowed or not required <= set(m):
        raise SpecError("Malformed")
    return m


def _check_reading(r) -> dict:
    if (not isinstance(r, dict) or not set(r) <= {1, 2, 3} or not {1, 2} <= set(r)
            or not all(is_uint(x) for x in r.values())):
        raise SpecError("Malformed")
    return r


def _erasing(value) -> bool:
    """The `state` record's key 9, alone, in the residue of the device's
    own erasure (peers.md, "A device's own erasure"): 1 to 64 pairs
    [device ID (32), X-Wing key (1,216)], strictly ascending by device ID."""
    return isinstance(value, list) and 1 <= len(value) <= 64 and all(
        isinstance(a, list) and len(a) == 2 and is_bytes(a[0], 32) and is_bytes(a[1], 1216)
        for a in value) and all(a[0] < b[0] for a, b in zip(value, value[1:]))


def _attribution(value) -> bool:
    """The `event` record's key 7 (roster.md, section 3.11): 1 to 64
    entries [type, ID] or [type, ID, label], the label 1 to 64 bytes of
    UTF-8, strictly ascending by type then ID."""
    if not (isinstance(value, list) and 1 <= len(value) <= 64):
        return False
    for a in value:
        if not (isinstance(a, list) and len(a) in (2, 3) and is_uint(a[0]) and a[0] <= 3
                and is_bytes(a[1], 32)):
            return False
        if len(a) == 3 and not (isinstance(a[2], str) and 1 <= len(a[2].encode()) <= 64):
            return False
    return all((a[0], a[1]) < (b[0], b[1]) for a, b in zip(value, value[1:]))


def _expressed_again(pairs) -> bool:
    """The `state` record's key 8: 1 or more [stream (16 bytes), incarnation
    from 1], strictly ascending by stream then incarnation."""
    return (isinstance(pairs, list) and len(pairs) >= 1
            and all(isinstance(p, list) and len(p) == 2 and is_bytes(p[0], 16)
                    and is_uint(p[1]) and p[1] >= 1 for p in pairs)
            and all((a[0], a[1]) < (b[0], b[1]) for a, b in zip(pairs, pairs[1:])))


def _ascending(ids, length: int = 32) -> bool:
    return (isinstance(ids, list) and all(is_bytes(i, length) for i in ids)
            and all(a < b for a, b in zip(ids, ids[1:])))


def _declined(value: bytes) -> dict:
    """A `declined` value (at-rest.md, "Tables"): key 1, the requests,
    [request ID (16), member, items], strictly ascending by request ID, no
    member twice, the items as a `leave` record's key 1 holds them, each
    device among key 3's; key 2, the grants named; key 3, the devices the
    items are sealed to with their keys, exactly while key 5 is absent;
    key 4, the T of the decline; key 5, [outcome, T] once it settled; key 6,
    the peers it deposits and collects at, as a `peers` record's key 1
    holds them, only while key 5 is absent. While pending, some request
    keeps items; once settled, none does."""
    m = _map(value, {1, 2, 3, 4, 5, 6}, {1, 2, 4})
    requests, grants = m[1], m[2]
    settled = 5 in m
    if (3 in m) == settled or not is_uint(m[4]):
        raise SpecError("Malformed")
    if 6 in m and (settled or not (isinstance(m[6], list) and 1 <= len(m[6]) <= MAX_PEER_HINTS
                                   and all(isinstance(u, str)
                                           and 1 <= len(u.encode()) <= MAX_PEER_URL
                                           for u in m[6]))):
        raise SpecError("Malformed")
    if not (_ascending(grants) and 1 <= len(grants) <= MAX_LEFT_GRANTS):
        raise SpecError("Malformed")
    devices = m.get(3, [])
    if 3 in m and not (isinstance(devices, list) and 1 <= len(devices) <= MAX_LEAVE_ITEMS
                       and all(isinstance(d, list) and len(d) == 4 and is_bytes(d[0], 32)
                               and is_bytes(d[1], ED25519_KEY) and is_bytes(d[2], MLDSA65_KEY)
                               and is_bytes(d[3], XWING_KEY) for d in devices)
                       and all(a[0] < b[0] for a, b in zip(devices, devices[1:]))):
        raise SpecError("Malformed")
    if settled and not (isinstance(m[5], list) and len(m[5]) == 2
                        and m[5][0] in (DECLINE_CONFIRMED, DECLINE_UNCONFIRMED)
                        and is_uint(m[5][0]) and is_uint(m[5][1])):
        raise SpecError("Malformed")
    listed = {bytes(d[0]) for d in devices}
    if not (isinstance(requests, list) and 1 <= len(requests) <= MAX_DECLINED_REQUESTS):
        raise SpecError("Malformed")
    for r in requests:
        if not (isinstance(r, list) and len(r) == 3 and is_bytes(r[0], 16)
                and isinstance(r[1], list) and len(r[1]) == 2 and is_uint(r[1][0])
                and r[1][0] in (0, 1) and is_bytes(r[1][1], 32)
                and isinstance(r[2], list) and len(r[2]) <= MAX_LEAVE_ITEMS
                and all(isinstance(e, list) and len(e) == 2 and is_bytes(e[0], 32)
                        and bytes(e[0]) in listed and is_bytes(e[1])
                        and MIN_MAILBOX_ITEM <= len(e[1]) <= MAX_LEAVE_ITEM for e in r[2])
                and all(a[0] < b[0] for a, b in zip(r[2], r[2][1:]))):
            raise SpecError("Malformed")
    if not all(a[0] < b[0] for a, b in zip(requests, requests[1:])):
        raise SpecError("Malformed")
    if len({(r[1][0], bytes(r[1][1])) for r in requests}) != len(requests):
        raise SpecError("Malformed")
    if any(r[2] for r in requests) == settled:
        raise SpecError("Malformed")
    return m


def read_value(table: int, item: bytes, value: bytes, log_id: bytes | None):
    """Each table's value, which must parse exactly."""
    if table == T_HEAD:
        m = _map(value, {1, 2, 3, 4, 5, 6}, {1, 2, 3})
        if 6 in m and not is_uint(m[6]):
            raise SpecError("Malformed")
        tips = m[3]
        if not (is_bytes(m[1], 16) and is_uint(m[2]) and m[2] >= 1 and isinstance(tips, list)
                and len(tips) <= MAX_TIPS):
            raise SpecError("Malformed")
        for t in tips:
            if not (isinstance(t, list) and len(t) == 4 and is_bytes(t[0], 32)
                    and is_bytes(t[1], 32) and is_uint(t[2]) and t[2] >= 1
                    and is_bytes(t[3], 32)):
                raise SpecError("Malformed")
        if any(a[0] + a[1] >= b[0] + b[1] for a, b in zip(tips, tips[1:])):
            raise SpecError("Malformed")
        if (4 in m) != (5 in m) or (4 in m and not (is_uint(m[4]) and 1 <= m[4] <= m[2]
                                                     and _ascending(m[5]))):
            raise SpecError("Malformed")
        return m
    if table == T_LOG:
        if len(value) != 33 or value[0] not in (LOG_SPACE, LOG_LIST, LOG_CHECKING, LOG_HELD):
            raise SpecError("Malformed")
        return {"kind": value[0], "log_key": value[1:]}
    if table == T_TIMELINE:
        return _check_reading(uncbor(value))
    if table == T_EPOCH:
        if len(value) != 8:
            raise SpecError("Malformed")
        return int.from_bytes(value, "big")
    if table in (T_NEXT_ENDPOINT, T_ANNOUNCED):
        if len(value) != 32:
            raise SpecError("Malformed")
        return value
    if table == T_EVENT:
        m = _map(value, {1, 2, 3, 4, 5, 6, 7, 8}, {1, 2, 3})
        if not (is_bytes(m[1]) and is_uint(m[2]) and S_VALID <= m[2] <= S_ALONE
                and is_uint(m[3]) and m[3] <= F_VERIFIED | F_PROVISIONAL):
            raise SpecError("Malformed")
        # Key 6: a kept unit of a forgotten past, its author's capabilities
        # at its place, frozen with state 1 or 2 (units.md, "The past of a
        # kept checkpoint").
        if 6 in m:
            caps = m[6]
            if m[2] not in (S_VALID, S_REFUSED) or not isinstance(caps, list) \
                    or len(caps) > 64 or not all(
                        isinstance(c, list) and len(c) == 2 and isinstance(c[0], str)
                        and 1 <= len(c[0].encode()) <= 64 and c[1] in (0, 1) for c in caps) \
                    or any((a[0].encode(), a[1]) >= (b[0].encode(), b[1])
                           for a, b in zip(caps, caps[1:])):
                raise SpecError("Malformed")
        # Key 7, its attribution, for a unit the write rule admits, whatever
        # its content became (state 1 or 2); key 8, the events that void a
        # unit the write rule voids, with state 2; each only beside key 6,
        # and never both.
        if 7 in m and not (6 in m and 8 not in m and _attribution(m[7])):
            raise SpecError("Malformed")
        if 8 in m and not (6 in m and m[2] == S_REFUSED and isinstance(m[8], list)
                           and 1 <= len(m[8]) <= 64 and all(is_bytes(x, 32) for x in m[8])
                           and all(a < b for a, b in zip(m[8], m[8][1:]))):
            raise SpecError("Malformed")
        if (4 in m) != (m[2] == S_REFUSED) or (
                4 in m and not (isinstance(m[4], str) and 1 <= len(m[4].encode()) <= MAX_CLASS)):
            raise SpecError("Malformed")
        if 5 in m:
            _check_reading(m[5])
        outer = uncbor(m[1])
        if not (isinstance(outer, list) and len(outer) == 2 and is_bytes(outer[0])
                and is_bytes(outer[1])):
            raise SpecError("Malformed")
        fields = uncbor(outer[0])
        own = ev.event_id(outer[0])
        if not isinstance(fields, dict) or own != item or fields.get(2, own) != log_id:
            raise SpecError("Malformed")
        return m
    if table == T_OBJECT:
        part = int.from_bytes(item[32:], "big")
        if part == 0:
            hd = _map(value, {1, 2, 3, 4}, {1, 2, 3, 4})
            if hd[1] != 1 or hd[2] != item[:32] or not is_bytes(hd[3]) \
                    or not (is_uint(hd[4]) and hd[4] <= MAX_OBJECT_SIZE):
                raise SpecError("Malformed")
        elif not SEALED_CHUNK_MIN <= len(value) <= MAX_CHUNK:
            raise SpecError("Malformed")
        return value
    if table == T_DROPPED:
        # Key 3, the height of a dropped parent of an event the log keeps of
        # its kept checkpoint's past, only with origin 1 (events.md,
        # "Placement and order"). Key 4, what the event gives an event that
        # names it as a parent, as the device read it when it dropped it:
        # 0 to 4 event IDs, strictly ascending, only with origin 1
        # (events.md, 3.11 Cuts, "A parent the replica dropped").
        m = _map(value, {1, 2, 3, 4}, {1})
        if m[1] not in (D_HELD, D_MISSING) or (2 in m) != (m[1] == D_HELD) \
                or (2 in m and not (is_uint(m[2]) and m[2] <= 255)) \
                or (3 in m and (m[1] != D_HELD or not is_uint(m[3]) or m[3] < 1)):
            raise SpecError("Malformed")
        if 4 in m:
            gave = m[4]
            if m[1] != D_HELD or not isinstance(gave, list) or len(gave) > 4 \
                    or not all(is_bytes(x) and len(x) == 32 for x in gave) \
                    or any(a >= b for a, b in zip(gave, gave[1:])):
                raise SpecError("Malformed")
        return m
    if table == T_KEY:
        if item[0] == K_RECORD:
            # A checkpoint's record object key: derived from rotation secrets
            # this device holds (1), or handed by a space snapshot (2).
            if len(value) != 33 or value[0] not in (BODY_DERIVED, BODY_HANDED):
                raise SpecError("Malformed")
            return {"source": value[0], "record_key": value[1:]}
        if item[0] == K_BODY:
            if not value or value[0] not in (BODY_DERIVED, BODY_HANDED) \
                    or len(value) != (33 if value[0] == BODY_DERIVED else 65):
                raise SpecError("Malformed")
            return {"source": value[0], "body_key": value[1:33], "handed_by": value[33:] or None}
        return kg.read_bundle(value)
    if table == T_OUTBOX:
        if len(value) != 32:
            raise SpecError("Malformed")
        return value
    if table == T_ACK:
        heads = uncbor(value)
        if not (_ascending(heads) and 1 <= len(heads) <= MAX_ACK_HEADS):
            raise SpecError("Malformed")
        return heads
    if table == T_LISTING:
        m = _map(value, {1, 2}, {1, 2})
        if not (is_bytes(m[1]) and is_uint(m[2])):
            raise SpecError("Malformed")
        return m
    if table == T_STATE:
        m = _map(value, {1, 2, 3, 4, 5, 6, 7, 8, 9, 10}, set())
        if not m or (9 in m and (len(m) != 1 or not _erasing(m[9]))) or (1 in m and not (_ascending(m[1]) and 1 <= len(m[1]) <= MAX_BASE_HEADS)) \
                or (2 in m and not (isinstance(m[2], list) and all(is_bytes(x) for x in m[2]))) \
                or (4 in m and not (_ascending(m[4]) and 1 <= len(m[4]) <= MAX_LEFT_GRANTS)) \
                or (5 in m and m[5] != 1) \
                or (10 in m and m[10] != 1) \
                or (6 in m and not (is_bytes(m[6]) and len(m[6]) == 32)) \
                or (7 in m and not (is_bytes(m[7]) and len(m[7]) == 32)) \
                or (8 in m and not _expressed_again(m[8])):
            raise SpecError("Malformed")
        if 3 in m:
            _check_reading(m[3])
        return m
    if table == T_PSEUDONYM:
        m = _map(value, {1, 2, 3}, set())
        if not m or (2 in m) != (3 in m) or not all(is_bytes(x, 32) for x in m.values()):
            raise SpecError("Malformed")
        return m
    if table in (T_INVITE, T_CLAIM):
        if len(value) != 96 or value[:32] != log_id or value[32:64] != item:
            raise SpecError("Malformed")
        return {"space": value[:32], "invite_entry": value[32:64], "secret": value[64:]}
    if table == T_REPLAY:
        if len(value) != 24:
            raise SpecError("Malformed")
        return {"epoch": int.from_bytes(value[:8], "big"),
                "counter": int.from_bytes(value[8:16], "big"),
                "window": int.from_bytes(value[16:], "big")}
    if table == T_VOUCHED:
        if len(value) != 32:
            raise SpecError("Malformed")
        return {"person": value}
    if table == T_ENDPOINT:
        if not 1 <= len(value) <= MAX_ENDPOINT_VALUE:
            raise SpecError("Malformed")
        return value
    if table == T_HELD:
        m = _map(value, {1, 2, 3}, {1, 2, 3})
        if not (is_bytes(m[1]) and 1 <= len(m[1]) <= MAX_HELD_TOKEN
                and is_uint(m[2]) and m[2] <= MAX_OBJECT_SIZE
                and is_bytes(m[3]) and 1 <= len(m[3]) <= MAX_HELD_STAMP):
            raise SpecError("Malformed")
        return m
    if table == T_RETENTION:
        m = _map(value, {1, 2, 3}, {1})
        # Key 2, the last read, exactly with state 2; key 3, that the
        # application asked to keep the object, only with state 3, and 1.
        if not (m[1] in (R_KEPT, R_CACHED, R_PUT) and (2 in m) == (m[1] == R_CACHED)
                and (2 not in m or is_uint(m[2]))
                and (3 not in m or (m[1] == R_PUT and is_uint(m[3]) and m[3] == 1))):
            raise SpecError("Malformed")
        return m
    if table == T_WELCOME:
        m = _map(value, {1, 2, 3, 4}, {1, 2, 3})
        # Key 4, the peers the welcome was deposited at: [origin, T,
        # count] entries, the origin as a deposit names its peer, T that of
        # the latest deposit there and count the deposits made there, 1 to
        # 4, strictly ascending by the origins' bytes, absent when there
        # are none.
        peers = m.get(4, [])
        if not (is_bytes(m[1], 32) and is_bytes(m[2]) and 1 <= len(m[2]) <= MAX_MAILBOX_ITEM
                and is_uint(m[3])
                and (4 not in m or (isinstance(peers, list)
                                    and 1 <= len(peers) <= MAX_WELCOME_PEERS))
                and all(isinstance(p, list) and len(p) == 3 and isinstance(p[0], str)
                        and 1 <= len(p[0].encode()) <= MAX_PEER_URL and is_uint(p[1])
                        and is_uint(p[2]) and 1 <= p[2] <= WELCOME_DEPOSITS
                        for p in peers)
                and all(a[0].encode() < b[0].encode() for a, b in zip(peers, peers[1:]))):
            raise SpecError("Malformed")
        return m
    if table == T_LEAVE:
        # admission.md, 3.17 Leave requests: key 1, the items kept to hand
        # over, [device ID, item] by device ID strictly ascending; key 2,
        # the T at which they were kept; key 3, 1 once the request is acted
        # on; key 4, the member the request names, [0 or 1, ID]. Exactly
        # one of keys 1 and 3.
        m = _map(value, {1, 2, 3, 4}, {2, 4})
        items = m.get(1, [])
        member = m[4]
        if not (is_uint(m[2]) and ((1 in m) != (3 in m))
                and isinstance(member, list) and len(member) == 2
                and is_uint(member[0]) and member[0] in (0, 1) and is_bytes(member[1], 32)
                and (3 not in m or (is_uint(m[3]) and m[3] == 1))
                and (1 not in m or (isinstance(items, list)
                                    and 1 <= len(items) <= MAX_LEAVE_ITEMS))
                and all(isinstance(e, list) and len(e) == 2 and is_bytes(e[0], 32)
                        and is_bytes(e[1]) and MIN_MAILBOX_ITEM <= len(e[1]) <= MAX_LEAVE_ITEM
                        for e in items)
                and all(a[0] < b[0] for a, b in zip(items, items[1:]))):
            raise SpecError("Malformed")
        return m
    if table == T_PEERS:
        m = _map(value, {1, 2}, set())
        if not m:
            raise SpecError("Malformed")
        def url(u) -> bool:
            return isinstance(u, str) and 1 <= len(u.encode()) <= MAX_PEER_URL
        if 1 in m and not (isinstance(m[1], list) and 1 <= len(m[1]) <= MAX_PEER_HINTS
                           and all(url(u) for u in m[1])):
            raise SpecError("Malformed")
        if 2 in m and not url(m[2]):
            raise SpecError("Malformed")
        return m
    if table == T_HOST:
        return value
    if table == T_DEPOSIT_KEYS:
        m = _map(value, {1, 2, 3, 4}, {1, 2})
        seen, latest = m[1], m[2]
        if not (isinstance(seen, list) and 1 <= len(seen) <= MAX_SEEN_KEYS
                and all(isinstance(e, list) and len(e) == 2 and is_bytes(e[0], 32)
                        and is_uint(e[1]) for e in seen)):
            raise SpecError("Malformed")
        if not (isinstance(latest, list) and 1 <= len(latest) <= 2
                and all(isinstance(e, list) and len(e) == 3 and is_bytes(e[0], 32)
                        and is_bytes(e[1], 32) and e[2] in (1, 2) for e in latest)
                and sum(1 for e in latest if e[2] == 1) == 1
                and len({bytes(e[0]) for e in latest}) == len(latest)):
            raise SpecError("Malformed")
        if 3 in m and m[3] != 1:
            raise SpecError("Malformed")
        if 4 in m:
            _check_reading(m[4])
        return m
    if table == T_TOKEN:
        if len(value) != TOKEN_BYTES or value[0] != 1 or value[33:65] != item[32:]:
            raise SpecError("Malformed")
        return value
    if table == T_FORGOTTEN:
        m = _map(value, {1, 2, 3, 5}, {1, 2})
        # Key 1, the grants the roster reached the device by when it forgot
        # the space, strictly ascending; key 3, the events of welcomes found
        # to rest on them, oldest first, none twice and none of key 1,
        # absent when there are none; key 5, 1, for an entry a decline
        # notice made that no welcome has confirmed, with one grant and no
        # key 3.
        grants, welcomed = m[1], m.get(3, [])
        if not (_ascending(grants) and 1 <= len(grants) <= MAX_FORGOTTEN_GRANTS
                and is_uint(m[2])
                and (3 not in m or (isinstance(welcomed, list)
                                    and 1 <= len(welcomed) <= MAX_FORGOTTEN_WELCOMED))
                and all(is_bytes(e, 32) for e in welcomed)
                and len({bytes(e) for e in welcomed}) == len(welcomed)
                and not {bytes(e) for e in welcomed} & {bytes(g) for g in grants}
                and (5 not in m or (m[5] == 1 and len(grants) == 1 and 3 not in m))):
            raise SpecError("Malformed")
        return m
    if table == T_DECLINED:
        return _declined(value)
    if table == T_NOTICE:
        # Key 1, the space; key 2, the person's grants the notice names,
        # strictly ascending; key 3, the T at which the device took it; key
        # 4, its expires_at; key 5, what taking it did: 1 forgot the held
        # space, 2 put the space on the forgotten list.
        m = _map(value, {1, 2, 3, 4, 5}, {1, 2, 3, 4})
        if not (is_bytes(m[1], 32) and _ascending(m[2])
                and 1 <= len(m[2]) <= MAX_NOTICE_GRANTS
                and is_uint(m[3]) and is_uint(m[4])
                and (5 not in m or m[5] in (NOTICE_FORGOT, NOTICE_LISTED))):
            raise SpecError("Malformed")
        return m
    if table == T_KEY_SET:
        # The device's pin of a device's key-set statements, its own included
        # (crypto.md, "Key-set pins"), the item that device's ID: key 1, the
        # pinned statement's seq, at least 1; key 2, its statement ID; key 3,
        # its prev, exactly when key 1 is above 1; key 4, its entry of code 4;
        # key 5, when present, the first conflicts found, 1 to 8, each
        # [seq, statement ID, space ID], no statement twice.
        m = _map(value, {1, 2, 3, 4, 5}, {1, 2, 4})
        if not (is_uint(m[1]) and m[1] >= 1 and is_bytes(m[2], 32) and is_bytes(m[4], 32)
                and (3 in m) == (m[1] > 1) and (3 not in m or is_bytes(m[3], 32))):
            raise SpecError("Malformed")
        if 5 in m:
            conflicts = m[5]
            if not (isinstance(conflicts, list) and 1 <= len(conflicts) <= MAX_KEY_SET_CONFLICTS
                    and all(isinstance(c, list) and len(c) == 3 and is_uint(c[0]) and c[0] >= 1
                            and is_bytes(c[1], 32) and is_bytes(c[2], 32) for c in conflicts)
                    and len({bytes(c[1]) for c in conflicts}) == len(conflicts)):
                raise SpecError("Malformed")
        return m
    if table == T_KEY_SET_WRITTEN:
        # Key 1, the seq of the latest statement of this device that a unit
        # it wrote in the log carries.
        m = _map(value, {1}, {1})
        if not (is_uint(m[1]) and m[1] >= 1):
            raise SpecError("Malformed")
        return m
    if table == T_EXPECTED:
        # Key 1, the T at which the application last named the space.
        m = _map(value, {1}, {1})
        if not is_uint(m[1]):
            raise SpecError("Malformed")
        return m
    if table == T_HOLD:
        # Key 1, the T at which the space was held; key 2, 1 when it was on
        # the forgotten list; key 3, for a log a held space's snapshot
        # carried, that space's ID. Keys 2 and 3 never together.
        m = _map(value, {1, 2, 3}, {1})
        if not (is_uint(m[1]) and (2 not in m or m[2] == 1)
                and (3 not in m or is_bytes(m[3], 32)) and not (2 in m and 3 in m)):
            raise SpecError("Malformed")
        return m
    if table == T_DEPOSIT:
        m = _map(value, {1, 2, 3, 4, 5, 6, 7}, {1, 2, 3, 4, 5, 6})
        if not (isinstance(m[1], str) and 1 <= len(m[1].encode()) <= MAX_PEER_URL
                and is_bytes(m[2], 32)
                and is_bytes(m[3]) and 1 <= len(m[3]) <= MAX_MAILBOX_ITEM
                and is_uint(m[5]) and is_uint(m[6])
                and (7 not in m or is_bytes(m[7], TOKEN_BYTES))):
            raise SpecError("Malformed")
        _check_reading(m[4])
        return m
    raise SpecError("Malformed")


def retention_value(state: int, read: int | None = None, keep: bool = False) -> bytes:
    """A `retention` record's value (at-rest.md, "Tables"): the state, for a
    cached object the timeline's T of its last read, rounded down, and for
    a put one whether the application asked to keep it."""
    if state == R_CACHED:
        return cbor({1: state, 2: read - read % READ_STEP})
    if state == R_PUT and keep:
        return cbor({1: state, 3: 1})
    return cbor({1: state})


def retention_after(record: dict | None, parts: bool, change: str, now: int = 0,
                    peer: bool = True) -> dict | None:
    """An object's opened `retention` value after one change (at-rest.md,
    "Retention", recording, an object the device put, and dropping):
    `record` is its value before or None, `parts` whether the device held
    parts of it before. `change` is "put", the device seals the object;
    "keep", the application asks to keep it; "held", an always-on peer
    holds it and a unit that names it (`released`), or no unit names it any
    more (`unnamed`); "drop", the application
    drops it, in a space with an always-on peer or, with `peer` false,
    without one. A drop that is refused raises NotAllowed. What is true of
    every object, such as that one in use is not dropped, is not here."""
    state = None if record is None else record[1]
    kept = state == R_KEPT or (state is None and parts) or (state == R_PUT and 3 in record)
    if change == "put":
        if state == R_PUT:
            return record
        return {1: R_PUT, 3: 1} if kept else {1: R_PUT}
    if change == "keep":
        return {1: R_PUT, 3: 1} if state == R_PUT else {1: R_KEPT}
    if change == "held":
        if state != R_PUT:
            return record
        return {1: R_KEPT} if kept else {1: R_CACHED, 2: now - now % READ_STEP}
    if change == "drop":
        if state == R_PUT and peer:
            raise SpecError("NotAllowed")
        return None
    raise ValueError(change)


def naming(units: dict, locator: bytes, replaced: set, released: set) -> set:
    """The units that name an object for its release (at-rest.md, "Retention",
    an object the device put), as a unit references it at a peer: those the
    device's log holds that list `locator` and are neither replaced nor
    released. `units` maps each unit of the log to the locators it lists,
    `replaced` are the units in the cover of a snapshot unit the log holds,
    and `released` those of released streams."""
    return {unit for unit, listed in units.items()
            if locator in listed and unit not in replaced and unit not in released}


def released(asked: dict, acknowledged: dict, names: set) -> bool:
    """Whether an object of state 3 leaves it (at-rest.md, "Retention", an
    object the device put): some always-on peer answered that it holds the
    object whole, to a question put after the device took that same peer's
    acknowledgement of heads that have a unit naming the object in their
    past. `asked` maps each peer that so answered to the events in the past
    of the heads it had acknowledged when the question was put, and
    `acknowledged` each peer to the events in the past of the heads it last
    acknowledged; `names` are the units that name the object (`naming`). No
    age enters: an answer to a question put before the acknowledgement
    releases nothing, however fresh."""
    return any(names & before and names & acknowledged.get(peer, set())
               for peer, before in asked.items())


def offered(asked: dict | None, after: bool, now: int, connected: bool = False) -> bool:
    """Whether a device asks an always-on peer now for an object of state 3
    that no unit waiting for that peer's acknowledgement names (at-rest.md,
    "Retention", an object the device put). `asked` is the device's latest
    question to that peer on this connection, {"at": T, "after": whether the
    peer had then acknowledged a unit naming the object}, or None; `after`
    says whether it has acknowledged one now; `connected`, that the
    connection was just granted the right to store. The wait counts by the
    lower estimate, the difference of two readings of T."""
    if connected or asked is None:
        return True
    return (after and not asked["after"]) or now - asked["at"] > PUT_OFFER


def unnamed(units: dict, locators: set, replaced: set, partial: bool = False) -> bool:
    """Whether a record of state 3 is replaced because no unit names its
    object any more (at-rest.md, "Retention", a put object that no unit
    names): no unit of the device's log lists one of the object's
    `locators`, leaving out `replaced`, the units in the cover of a snapshot
    unit the replica uses. A unit of a released stream, or in the cover of
    a snapshot the replica does not use yet, still lists it; and a partial
    replica replaces no record this way."""
    if partial:
        return False
    return not any(locators & set(listed) for unit, listed in units.items()
                   if unit not in replaced)


def evictable(records: dict, own: set, pending: set, in_use: set) -> list:
    """The objects a device may drop for its budget, the first to go first
    (at-rest.md, "Retention"): `records` maps each object that has parts to
    its opened `retention` value or None; `own` are Frasil's own objects,
    `pending` those of this device's units not yet durable, `in_use` those
    a read or a transfer is using."""
    return [oid for _, oid in sorted(
        (m[2], oid) for oid, m in records.items()
        if m is not None and m[1] == R_CACHED
        and oid not in own and oid not in pending and oid not in in_use)]


def held_value(token: bytes, size: int, stamp: bytes) -> bytes:
    """A `held` record's value (at-rest.md, "Tables")."""
    return cbor({1: token, 2: size, 3: stamp})


# ---------------------------------------------------------------------------
# Held objects (at-rest.md, "Held objects"): the object provider, a put in
# two passes, a serve that seals the chunks again, a receive that writes
# through the provider, and the records each commits.


class Provider:
    """A model of the application's object provider: files by token, each
    with a stamp, and the tokens it was told to forget. `create` names a
    received plaintext by the hint, or by the object ID, and stamps it with
    the first 16 bytes of its SHA-256."""

    def __init__(self):
        self.files: dict[bytes, tuple[bytes, bytes]] = {}
        self.forgotten: list[bytes] = []

    def put(self, token: bytes, data: bytes, stamp: bytes) -> None:
        self.files[token] = (data, stamp)

    def stat(self, token: bytes):
        file = self.files.get(token)
        return None if file is None else (len(file[0]), file[1])

    def read(self, token: bytes, offset: int, length: int) -> bytes:
        """`open(token)`, then one read at an offset."""
        return self.files[token][0][offset:offset + length]

    def create(self, space: bytes, oid: bytes, size: int, hint: bytes) -> "Writer":
        return Writer(self, hint or b"object/" + oid[:8].hex().encode())

    def forget(self, token: bytes) -> None:
        self.forgotten.append(token)


class Writer:
    """A provider's writer: takes the plaintext in order, then finishes
    with a token and a stamp, or aborts."""

    def __init__(self, provider: Provider, token: bytes):
        self.provider, self.token, self.data, self.done = provider, token, b"", None

    def write(self, data: bytes) -> None:
        self.data += data

    def finish(self) -> tuple[bytes, bytes]:
        stamp = sha256(self.data)[:16]
        self.provider.put(self.token, self.data, stamp)
        self.done = "finished"
        return self.token, stamp

    def abort(self) -> None:
        self.done = "aborted"


def seal_chunk(space: bytes, keys: dict, okey: bytes, oid: bytes, size: int, index: int,
               plain: bytes) -> dict:
    """`chunk_i` from `plain_i` alone (units.md, "Objects")."""
    aad = units.chunk_aad(space, oid, size, index)
    nonce = hmac256(keys["nonce_key"], aad + plain)[:units.NONCE_BYTES]
    return {"index": index, "aad": aad, "nonce": nonce,
            "sealed": nonce + xchacha20poly1305_seal(okey, nonce, plain, aad)}


def _plain_length(size: int, chunk: int, index: int) -> int:
    return min(chunk, size - index * chunk) if size else 0


def held_records(oid: bytes, header: bytes, token: bytes, size: int, stamp: bytes) -> list:
    """The two records a held object has: its part 0, and its `held`
    record."""
    return [(T_OBJECT, oid + u32be(0), header), (T_HELD, oid, held_value(token, size, stamp))]


def put_held(space: bytes, content_key: bytes, key_ref: bytes, provider: Provider,
             token: bytes, chunk: int = units.CHUNK_BYTES) -> dict:
    """at-rest.md, "Held objects", putting, in order: two passes over the
    plaintext, then one commit."""
    # 1. The size and the stamp.
    stat = provider.stat(token)
    if stat is None:
        raise SpecError("Changed")
    size, stamp = stat
    keys = units.object_keys(content_key)
    # 2. Pass one: the object ID over the whole plaintext.
    plaintext = provider.read(token, 0, size)
    if len(plaintext) != size:
        raise SpecError("Changed")
    oid = hmac256(keys["id_key"], plaintext)
    okey = units.object_key(content_key, oid)
    # 3. Pass two: each chunk sealed and hashed into the digest.
    header = units.object_header(oid, key_ref, size)
    digest = hashlib.sha256(u32be(len(header)) + header)
    chunks = []
    for i in range(units.chunk_count(size, chunk)):
        plain = provider.read(token, i * chunk, _plain_length(size, chunk, i))
        if len(plain) != _plain_length(size, chunk, i):
            raise SpecError("Changed")
        sealed = seal_chunk(space, keys, okey, oid, size, i, plain)
        digest.update(sealed["sealed"])
        chunks.append(sealed)
    locator = oid + digest.digest()
    # 4. The stamp again.
    if provider.stat(token) != (size, stamp):
        raise SpecError("Changed")
    # 5. One commit.
    return {"id": oid, "header": header, "chunks": chunks, "locator": locator,
            "records": held_records(oid, header, token, size, stamp)}


def serve_held(space: bytes, content_key: bytes, record: dict, locator: bytes,
               provider: Provider, first: int, count: int,
               chunk: int = units.CHUNK_BYTES) -> dict:
    """at-rest.md, "Held objects", serving, in order: the chunks `first` to
    `first + count - 1` sealed again from the plaintext, or "not held"."""
    oid, token, size, stamp = record["id"], record["token"], record["size"], record["stamp"]
    # 1. The size and the stamp are the record's.
    if provider.stat(token) != (size, stamp):
        return {"outcome": "not held", "step": 1}
    keys = units.object_keys(content_key)
    okey = units.object_key(content_key, oid)
    n = units.chunk_count(size, chunk)
    last = min(first + count, n)
    whole = first == 0 and last == n
    chunks, plaintext = [], hashlib.sha256()
    read_id = hmac.new(keys["id_key"], b"", hashlib.sha256)
    header = units.object_header(oid, record["key_ref"], size)
    digest = hashlib.sha256(u32be(len(header)) + header)
    # 2. Each chunk asked for.
    for i in range(first, last):
        plain = provider.read(token, i * chunk, _plain_length(size, chunk, i))
        if len(plain) != _plain_length(size, chunk, i):
            return {"outcome": "not held", "step": 2}
        sealed = seal_chunk(space, keys, okey, oid, size, i, plain)
        read_id.update(plain)
        digest.update(sealed["sealed"])
        chunks.append(sealed)
    # 3. A serve from chunk 0 to the end checks the ID and the digest.
    if whole and (read_id.digest() != oid or digest.digest() != locator[32:]):
        return {"outcome": "not held", "step": 3}
    return {"outcome": "held", "chunks": chunks}


def receive_held(space: bytes, content_key: bytes | None, okey: bytes | None, locator: bytes,
                 header: bytes, chunks: list, provider: Provider, hint: bytes = b"",
                 chunk: int = units.CHUNK_BYTES) -> dict:
    """at-rest.md, "Held objects", receiving, in order: the chunks, in
    order, written through the provider as they open, then the checks of
    the whole, then one commit. With `k(S)` the object ID is checked; with
    the object key alone, only the digest."""
    oid = locator[:32]
    hd = uncbor(header)
    size = hd[4]
    if content_key is not None:
        okey = units.object_key(content_key, oid)
    # 1. A writer, once the header is held.
    writer = provider.create(space, oid, size, hint)
    digest = hashlib.sha256(u32be(len(header)) + header)
    written = hmac.new(units.object_keys(content_key)["id_key"], b"", hashlib.sha256) \
        if content_key is not None else None
    try:
        # 2. Each chunk, in order, opened and written through.
        for i, sealed in enumerate(chunks):
            try:
                plain = xchacha20poly1305_open(okey, sealed[:units.NONCE_BYTES],
                                               sealed[units.NONCE_BYTES:],
                                               units.chunk_aad(space, oid, size, i))
            except Exception:
                raise SpecError("Decrypt")
            writer.write(plain)
            digest.update(sealed)
            if written is not None:
                written.update(plain)
        # 3. The whole: the digest, and with k(S) the object ID.
        if digest.digest() != locator[32:]:
            raise SpecError("ObjectMismatch")
        if written is not None and written.digest() != oid:
            raise SpecError("ObjectMismatch")
    except SpecError:
        writer.abort()
        raise
    # 4. The token and the stamp, and one commit.
    token, stamp = writer.finish()
    return {"token": token, "stamp": stamp, "plaintext": writer.data,
            "records": held_records(oid, header, token, size, stamp)}


def open_record(store_secret: bytes, log_key: bytes | None, addr: bytes, record: bytes,
                log_id: bytes | None) -> dict:
    """at-rest.md, "Opening a record", in order. `log_id` and `log_key` are
    the caller's: None for a device-wide table."""
    if len(addr) != ADDRESS_BYTES or addr[TAG_BYTES] not in TABLES:
        raise SpecError("Malformed")
    table = addr[TAG_BYTES]
    scope = TABLES[table][1]
    if (scope == DEVICE) != (log_id is None) or addr[:TAG_BYTES] != scope_tag(store_secret,
                                                                             log_id):
        raise SpecError("Malformed")
    if not record:
        raise SpecError("Malformed")
    if record[0] != VERSION:
        raise SpecError("UnsupportedVersion")
    if len(record) < MIN_RECORD:
        raise SpecError("Malformed")
    scope_key = store_secret if scope == DEVICE else log_key
    plaintext = xchacha20poly1305_open(seal_key(scope_key), record[1:25], record[25:],
                                       record_aad(addr))
    n = int.from_bytes(plaintext[:4], "big")
    item = plaintext[4:4 + n]
    if len(plaintext) < 4 or len(item) != n or not item_ok(table, item) \
            or item_tag(scope_key, table, item) != addr[TAG_BYTES + 1:]:
        raise SpecError("Malformed")
    return {"table": TABLES[table][0], "item": item,
            "value": read_value(table, item, plaintext[4 + n:], log_id)}


# ---------------------------------------------------------------------------
# The mark and continuity (at-rest.md, "The mark" and "Continuity").

MARK_BYTES = 1 + 24 + 16 + 8 + 16                                      # 65
MODE_DEVICE_BOUND, MODE_NEVER_RESTORED, MODE_NONE = "device-bound", "never-restored", "none"


def mark_aad(device_id: bytes) -> bytes:
    return MARK_LABEL + bytes([VERSION]) + device_id


def seal_mark(store_secret: bytes, device_id: bytes, store_id: bytes, generation: int,
              nonce: bytes) -> bytes:
    return bytes([VERSION]) + nonce + xchacha20poly1305_seal(
        seal_key(store_secret), nonce, store_id + generation.to_bytes(8, "big"),
        mark_aad(device_id))


def open_mark(store_secret: bytes, device_id: bytes, mark: bytes) -> tuple[bytes, int]:
    if not mark:
        raise SpecError("Malformed")
    if mark[0] != VERSION:
        raise SpecError("UnsupportedVersion")
    if len(mark) != MARK_BYTES:
        raise SpecError("Malformed")
    plain = xchacha20poly1305_open(seal_key(store_secret), mark[1:25], mark[25:],
                                   mark_aad(device_id))
    return plain[:16], int.from_bytes(plain[16:], "big")


def continuity(mode: str, head: dict | None, mark: bytes | None, store_secret: bytes,
               device_id: bytes) -> str:
    """at-rest.md, continuity, in order: Current or Restored."""
    if head is None:
        return "Restored"
    if mode == MODE_NEVER_RESTORED:
        return "Current"
    if mode != MODE_DEVICE_BOUND or mark is None:
        return "Restored"
    try:
        store_id, generation = open_mark(store_secret, device_id, mark)
    except SpecError:
        return "Restored"
    return "Current" if (store_id, generation) == (head[1], head[2]) else "Restored"


def may_sign(head: dict, log_id: bytes) -> bool:
    """at-rest.md, "After a restore": only in a log synced since."""
    return 4 not in head or log_id in head[5]


def head_value(store_id: bytes, generation: int, tips, restored: int | None = None,
               confirmed=()) -> bytes:
    m = {1: store_id, 2: generation,
         3: [list(t) for t in sorted(tips, key=lambda t: t[0] + t[1])], 6: REVISION}
    if restored is not None:
        m[4], m[5] = restored, sorted(confirmed)
    return cbor(m)


def check_head_revision(head: dict) -> str:
    """at-rest.md, "Continuity": before `continuity`, a head without key 6
    or of another revision refuses the store."""
    return "Opens" if head.get(6) == REVISION else "RevisionMismatch"


# ---------------------------------------------------------------------------
# Vectors.


def _expect(function, *args, **kwargs) -> str:
    try:
        function(*args, **kwargs)
    except SpecError as error:
        return str(error)
    return "accepted"


def _flip(data: bytes, i: int) -> bytes:
    return data[:i] + bytes([data[i] ^ 1]) + data[i + 1:]


PRF_OUTPUT_LABEL = "identity/passkey-1/prf-output"


def _persons() -> dict:
    """identity.json's two persons: the first events of their lists."""
    alice = identity.Person("laptop", prefix="identity/alice")
    bob = identity.Person("laptop", prefix="identity/bob")
    return {"alice": alice.id, "bob": bob.id}


def _keys_json(keys: dict) -> dict:
    return {n: h(keys[n]) for n in SEEDS}


def _sealed_device_keys(persons: dict) -> tuple[list, list]:
    """The families `sealed_device_keys` and `sealed_device_keys_refusals`."""
    alice, bob = persons["alice"], persons["bob"]
    browser, desktop, sensor = (fixture_keys(n) for n in ("browser", "desktop", "sensor"))
    output = example(PRF_OUTPUT_LABEL)
    unlock = passkey_unlock_key(alice, output)
    unlock_bob = passkey_unlock_key(bob, output)
    external = example("unlock-key")
    by_passkey = seal_device_keys(KIND_PASSKEY_UNLOCK, unlock, alice, browser,
                                  example("at-rest/nonce/device-keys/1")[:24])
    by_key = seal_device_keys(KIND_UNLOCK_KEY, external, alice, desktop,
                              example("at-rest/nonce/device-keys/2")[:24])
    member = seal_device_keys(KIND_UNLOCK_KEY, external, ZERO_PERSON, sensor,
                              example("at-rest/nonce/device-keys/3")[:24])
    cases = []
    for name, sealed, keys, kind, key, person, extra in [
        ("a browser, kind 1, under its passkey's unlock key", by_passkey, browser,
         KIND_PASSKEY_UNLOCK, unlock, alice,
         {"prf_output": h(output),
          "note": "the unlock key of identity.json's first passkey: alice's person ID and "
                  "that passkey's PRF output"}),
        ("a desktop, kind 2, under an unlock key from the platform's keychain", by_key, desktop,
         KIND_UNLOCK_KEY, external, alice,
         {"note": "32 bytes from another source; the sealing key is derived from them"}),
        ("a device member, kind 2, with a zero person ID", member, sensor, KIND_UNLOCK_KEY,
         external, ZERO_PERSON, {"note": "the person ID field is 32 zero bytes"}),
    ]:
        opened = open_device_keys(sealed["blob"], kind, key, person, keys_device_id(keys))
        assert opened == keys
        pub = public_keys(keys)
        cases.append({
            "name": name, **extra, "key_kind": kind, "key": h(key),
            "sealing_key": h(sealed["sealing_key"]), "person_id": h(person),
            "identity": h(pub["identity"]), "kc": h(pub["kc"]), "device_id": h(pub["device_id"]),
            "keys": _keys_json(keys), "plaintext": h(sealed["plaintext"]),
            "header": h(sealed["header"]), "aad": h(sealed["aad"]),
            "nonce": h(sealed["nonce"]), "sealed": h(sealed["blob"]),
        })

    def refuse(name, blob, kind, key, reason, person=alice, dev=None):
        return {"name": name, "sealed": h(blob), "key_kind": kind, "key": h(key),
                "expected_person": None if person is None else h(person),
                "expected_device": None if dev is None else h(dev),
                "error": _expect(open_device_keys, blob, kind, key, person, dev),
                "reason": reason}

    blob = by_key["blob"]
    header = by_key["header"]
    key2 = device_sealing_key(KIND_UNLOCK_KEY, external)
    n4 = example("at-rest/nonce/device-keys/4")[:24]
    n5 = example("at-rest/nonce/device-keys/5")[:24]
    forged = header + n4 + xchacha20poly1305_seal(key2, n4, device_keys_plaintext(browser),
                                                  SEALED_DEVICE_KEYS + header)
    # The desktop's identity seed beside another device's ML-DSA-65 seed:
    # the Ed25519 key is the desktop's, the device ID another.
    n6 = example("at-rest/nonce/device-keys/6")[:24]
    mixed = header + n6 + xchacha20poly1305_seal(
        key2, n6, device_keys_plaintext({**desktop, "mldsa_seed": browser["mldsa_seed"]}),
        SEALED_DEVICE_KEYS + header)
    later = header + n5 + xchacha20poly1305_seal(
        key2, n5, b"\x02" + device_keys_plaintext(desktop)[1:], SEALED_DEVICE_KEYS + header)
    direct = header + n5 + xchacha20poly1305_seal(external, n5, by_key["plaintext"],
                                                  SEALED_DEVICE_KEYS + header)
    pk_zero = by_passkey["blob"][:34] + ZERO_PERSON + by_passkey["blob"][66:]
    refusals = [
        refuse("another unlock key", blob, KIND_UNLOCK_KEY, example("other-unlock-key"),
               "the AEAD fails"),
        refuse("sealed directly under a kind 2 key, not the key derived from it", direct,
               KIND_UNLOCK_KEY, external, "a kind 2 unlock key is never used as it is"),
        refuse("the unlock key the same passkey derives for another person", by_passkey["blob"],
               KIND_PASSKEY_UNLOCK, unlock_bob, "the unlock key binds the person ID"),
        refuse("a changed ciphertext byte", _flip(blob, len(blob) - 20), KIND_UNLOCK_KEY,
               external, "the AEAD fails"),
        refuse("a changed device ID in the header", _flip(blob, 5), KIND_UNLOCK_KEY, external,
               "the header is associated data"),
        refuse("a changed person ID in the header, not checked by the caller", _flip(blob, 40),
               KIND_UNLOCK_KEY, external, "only the AEAD catches it: the header is associated "
               "data", person=None),
        refuse("another person than the one expected", blob, KIND_UNLOCK_KEY, external,
               "the caller named another person", person=bob),
        refuse("a device member's keys opened as a person's", member["blob"], KIND_UNLOCK_KEY,
               external, "the person ID is zero; the caller named alice"),
        refuse("another device than the one expected", blob, KIND_UNLOCK_KEY, external,
               "the caller named another device",
               dev=keys_device_id(browser)),
        refuse("kind 1 keys opened as kind 2", by_passkey["blob"], KIND_UNLOCK_KEY, external,
               "the key kind differs"),
        refuse("the kind byte changed", bytes([1, 1]) + blob[2:], KIND_PASSKEY_UNLOCK, external,
               "the header is associated data"),
        refuse("kind 1 with a zero person ID", pk_zero, KIND_PASSKEY_UNLOCK, unlock,
               "a passkey belongs to a person", person=ZERO_PERSON),
        refuse("an unknown version", bytes([2]) + blob[1:], KIND_UNLOCK_KEY, external,
               "a reader never guesses at a version it does not know"),
        refuse("an unknown key kind", bytes([1, 9]) + blob[2:], KIND_UNLOCK_KEY, external,
               "kinds 1 and 2 only"),
        refuse("one byte short", blob[:-1], KIND_UNLOCK_KEY, external,
               f"sealed device keys are exactly {SEALED_DEVICE_KEYS_BYTES} bytes"),
        refuse("one byte long", blob + b"\x00", KIND_UNLOCK_KEY, external,
               f"sealed device keys are exactly {SEALED_DEVICE_KEYS_BYTES} bytes"),
        refuse("keys that do not match the device ID", forged, KIND_UNLOCK_KEY, external,
               "the three seeds must give the header's device ID"),
        refuse("the device's identity seed with another ML-DSA-65 seed", mixed,
               KIND_UNLOCK_KEY, external,
               "the Ed25519 key matches, but the keys' kc and so the device ID do not"),
        refuse("an unknown layout of the keys inside", later, KIND_UNLOCK_KEY, external,
               "the plaintext's layout version is 1"),
    ]
    return cases, refusals


class _Store:
    """One device's store in the vectors: the store secret, its log keys, and
    the fixed nonces the vectors use."""

    def __init__(self, name: str, store_secret: bytes):
        self.name, self.s = name, store_secret
        self.log_keys: dict[bytes, bytes] = {}

    def key_for(self, log_id):
        return self.s if log_id is None else self.log_keys[log_id]

    def seal(self, table: int, item: bytes, value: bytes, log_id=None, label: str = "") -> dict:
        k = self.key_for(log_id)
        addr = address(self.s, k, table, item, log_id)
        nonce = example(f"at-rest/{self.name}/nonce/{label or TABLES[table][0]}")[:24]
        return {"address": addr, **seal_record(k, addr, item, value, nonce)}

    def open(self, addr: bytes, record: bytes, log_id=None) -> dict:
        return open_record(self.s, None if log_id is None else self.log_keys.get(log_id), addr,
                           record, log_id)


def _make_reading(t: int, run: int, w: int | None = None) -> dict:
    r = {1: t, 2: run}
    if w is not None:
        r[3] = w
    return r


def _plain(value):
    """A decoded value as the JSON shows it: bytes in hex, keys as text."""
    if isinstance(value, bytes):
        return h(value)
    if isinstance(value, dict):
        return {str(k): _plain(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_plain(v) for v in value]
    return value


def declined_devices(admins: list) -> list:
    """The devices a `declined` record's items are sealed to, each with its
    keys: fixed bytes of the right lengths, by device ID."""
    out = []
    for i, admin in enumerate(admins):
        tag = f"at-rest/declined/keys/{i + 1}"
        out.append([admin, example(tag + "/ed"), (example(tag + "/mldsa") * 61)[:MLDSA65_KEY],
                    (example(tag + "/xwing") * 38)[:XWING_KEY]])
    return out


# The peers a pending `declined` record of at-rest.json's `records` names.
DECLINED_PEERS = ["https://peer-a.example", "https://peer-b.example"]


def declined_rows(device_id: bytes, item: bytes, admins: list) -> list:
    """The `declined` records of at-rest.json's `records`: a pending decline
    of the device member and the person, the same once the person's request
    was acknowledged, and a confirmed and an unconfirmed one."""
    person = example("at-rest/declined/person")
    ids = sorted([example("at-rest/declined/request/device")[:16],
                  example("at-rest/declined/request/person")[:16]])
    members = {ids[0]: [0, device_id], ids[1]: [1, person]}
    grants = sorted([example("at-rest/declined/grant/device"),
                     example("at-rest/declined/grant/person")])
    devices = declined_devices(admins)
    both = [[a, item] for a in admins]

    def requests(kept):
        return [[r, members[r], both if r in kept else []] for r in ids]
    device_request = next(r for r in ids if members[r][0] == 0)
    return [
        ("a pending decline of the device member and of the person",
         {1: requests(set(ids)), 2: grants, 3: devices, 4: 172800, 6: DECLINED_PEERS},
         "declined/pending",
         "admission.md, \"A declined welcome\": the item is the space ID; key 1 each request "
         "with the member it names and its items, as a leave record keeps them; key 2 the "
         "grants they name; key 3 the administering devices they are sealed to, with their "
         "keys, by which an acknowledgement is checked; key 4 the T of the decline; key 6 "
         "the peers the welcome named, where its deposits are kept and its device mailbox "
         "collected while it is pending"),
        ("a pending decline whose request for the person was acknowledged",
         {1: requests({device_request}), 2: grants, 3: devices, 4: 172800},
         "declined/one-acknowledged",
         "\"At a decliner\": the acknowledged request keeps no item; the other keeps its "
         "items, so the decline is still pending; no key 6: the welcome named no peer"),
        ("a confirmed decline", {1: requests(set()), 2: grants, 4: 172800, 5: [1, 259200]},
         "declined/confirmed",
         "key 5: confirmed at T 259200; no item, no key and no peer is kept once it settled"),
        ("an unconfirmed decline", {1: requests(set()), 2: grants, 4: 172800,
                                    5: [2, 172800 + 30 * 86400]},
         "declined/unconfirmed",
         "key 5: unconfirmed once mailbox_retention, 30 days, passed since key 4"),
    ]


def at_rest_vectors(persons: dict | None = None) -> dict:
    """at-rest.json: the families of at-rest.md, "Test vectors"."""
    persons = persons or _persons()
    alice = persons["alice"]
    keys = fixture_keys("browser")
    s = keys["store_secret"]
    signer = ev.signer_for(keys["identity_seed"], "browser")
    device_id = signer.device_id
    assert device_id == keys_device_id(keys)
    store = _Store("browser", s)
    store_id = example("at-rest/browser/store-id")[:16]

    space = example("at-rest/space")                      # a space's ID: its genesis's ID
    store.log_keys[space] = example("at-rest/browser/log-key/space")
    store.log_keys[alice] = example("at-rest/browser/log-key/alice")
    L = store.log_keys[space]

    derivations = {
        "store_secret": h(s),
        "seal_key(store secret)": h(seal_key(s)),
        "tag_key(store secret)": h(tag_key(s)),
        "space": h(space),
        "log_key(space)": h(L),
        "seal_key(log key)": h(seal_key(L)),
        "tag_key(log key)": h(tag_key(L)),
        "scope_tag(space)": h(scope_tag(s, space)),
        "scope_tag(alice's list)": h(scope_tag(s, alice)),
        "app_key(log key, \"com.example.index\")": h(app_key(L, b"com.example.index")),
        "app_key(store secret, \"com.example.settings\")": h(app_key(s, b"com.example.settings")),
    }

    sealed_cases, sealed_refusals = _sealed_device_keys(persons)

    # A unit the browser signs in the space at seq 1, and an object.
    content_key = example("at-rest/space/content-key")
    rotation = example("at-rest/space/rotation")
    key_ref = kg.encode_set([rotation])
    stream = example("at-rest/stream")[:16]
    obj = units.seal_object(space, content_key, key_ref, b"an attachment at rest", chunk=16)
    inner = units.encode_inner(units.TYPE_RECORDS, b"a record")
    unit = units.make_unit(signer, space, 1, None, [space], stream, key_ref, content_key, inner,
                           example("at-rest/unit-nonce")[:24])
    unit_id = unit["id"]
    reading = _make_reading(86400, 3, 1792800000)
    unit_value = cbor({1: unit["signed"], 2: S_VALID, 3: F_VERIFIED, 5: reading})

    rows = []

    def add(name: str, table: int, item: bytes, value: bytes, log_id=None, label: str = "",
            note: str = "") -> dict:
        sealed = store.seal(table, item, value, log_id, label)
        opened = store.open(sealed["address"], sealed["record"], log_id)
        rows.append({
            "name": name, "table": table, "table_name": TABLES[table][0],
            "log": None if log_id is None else h(log_id),
            "item": h(item), "value": h(value), "opened": _plain(opened["value"]),
            "address": h(sealed["address"]), "plaintext": h(sealed["plaintext"]),
            "aad": h(sealed["aad"]), "nonce": h(sealed["nonce"]),
            "record": h(sealed["record"]),
            **({"log_key": h(store.log_keys[log_id])}
               if log_id is not None and log_id != space else {}),
            **({"note": note} if note else {}),
        })
        return sealed

    tips = [(space, device_id, 1, unit_id)]
    head = add("the head: generation 2, one tip", T_HEAD, b"", head_value(store_id, 2, tips))
    add("the space's log key", T_LOG, space, bytes([LOG_SPACE]) + L, label="log/space")
    add("alice's list's log key", T_LOG, alice, bytes([LOG_LIST]) + store.log_keys[alice],
        label="log/alice")
    add("the log key of a space followed only to check a welcome", T_LOG,
        example("at-rest/checking/space"),
        bytes([LOG_CHECKING]) + example("at-rest/checking/log-key"), label="log/checking",
        note="admission.md, \"Taking a welcome\": a log of kind 3 when the device opens is "
             "forgotten, and its forgotten record kept; the commit that keeps the space puts "
             "the record again as kind 1 with the same log key")
    held_space, carried_log = example("at-rest/held/space"), example("at-rest/held/carried")
    store.log_keys[held_space] = example("at-rest/held/log-key")
    store.log_keys[carried_log] = example("at-rest/held/carried-log-key")
    add("the log key of a space held for the application", T_LOG, held_space,
        bytes([LOG_HELD]) + store.log_keys[held_space], label="log/held",
        note="admission.md, \"A welcome held for the application\": the commit that holds "
             "the space puts its log record as kind 4 with a hold record; accepting it puts "
             "the record again as kind 1 with the same log key")
    add("a space the application expects", T_EXPECTED, example("at-rest/expected/space"),
        cbor({1: 259200}), label="expected",
        note="admission.md, \"A welcome held for the application\": the item is the space "
             "ID; key 1 the T at which the application last named it")
    add("the timeline's last reading", T_TIMELINE, b"", cbor(reading))
    add("the ephemeral epoch", T_EPOCH, b"", (7).to_bytes(8, "big"),
        note="ext-ephemeral.md's epoch")
    add("the seed of the announced next member endpoint key", T_NEXT_ENDPOINT, b"",
        example("at-rest/next-endpoint"), note="ext-next-endpoints.md's next seed")
    deposit_peer = example("at-rest/deposit-peer")
    first_key, second_key = example("at-rest/deposit-key/1"), example("at-rest/deposit-key/2")
    add("a peer's deposit keys: two issuing keys seen, the latest list, a pause",
        T_DEPOSIT_KEYS, deposit_peer,
        cbor({1: [[first_key, 86400], [second_key, 691200]],
              2: [[second_key, example("at-rest/deposit-public/2"), 1],
                  [first_key, example("at-rest/deposit-public/1"), 2]],
              4: reading}),
        note="ext-deposit-tokens.md, 3.2 and 3.11: the item is the peer's ID")
    token_nonce = example("at-rest/token-nonce")
    add("an unspent deposit token", T_TOKEN, deposit_peer + token_nonce,
        bytes([1]) + second_key + token_nonce + example("at-rest/token-mac") * 2,
        note="ext-deposit-tokens.md, 3.5: the item is the peer's ID and the token's nonce")
    add("a deposit refused busy, kept to deposit again, paid with a token", T_DEPOSIT,
        example("at-rest/deposit-id")[:16],
        cbor({1: "https://peer.example", 2: example("at-rest/deposit-address"),
              3: b"a sealed welcome", 4: reading, 5: 1, 6: 86460,
              7: bytes([1]) + second_key + token_nonce + example("at-rest/token-mac") * 2}),
        note="transport.md, \"A sender keeps what was refused\"")
    forgotten_grants = sorted([example("at-rest/forgotten/device-grant"),
                               example("at-rest/forgotten/person-grant")])
    add("a space forgotten while its roster granted the device and its person", T_FORGOTTEN,
        example("at-rest/forgotten/space"), cbor({1: forgotten_grants, 2: 172800}),
        label="forgotten/granted",
        note="admission.md, \"The forgotten list\": the item is the space ID; key 1 the most "
             "senior grant in force of the device and of its person, ascending")
    add("a forgotten space whose welcomes rested twice on the grant it was forgotten under",
        T_FORGOTTEN, example("at-rest/forgotten/space/welcomed"),
        cbor({1: [example("at-rest/forgotten/device-grant")], 2: 172800,
              3: [example("at-rest/forgotten/delivery/2"),
                  example("at-rest/forgotten/delivery/1")]}),
        label="forgotten/welcomed",
        note="key 3: the events those welcomes named, oldest first, each a later delivery "
             "under the same grant, so that the same welcome costs no fetch again")
    unit_rec = add("the browser's unit: valid, signature verified", T_EVENT, unit_id,
                   unit_value, space)
    add("the object's header", T_OBJECT, obj["id"] + (0).to_bytes(4, "big"), obj["header"],
        space, label="object/0")
    add("the object's first chunk", T_OBJECT, obj["id"] + (1).to_bytes(4, "big"),
        obj["chunks"][0]["sealed"], space, label="object/1")
    add("a rotation's secrets: content key and upload seed", T_KEY,
        bytes([K_ROTATION]) + rotation,
        kg.make_bundle(content_key, example("at-rest/space/upload-seed")), space,
        label="key/rotation")
    merged = sorted([rotation, example("at-rest/space/rotation-2")])
    add("a merged state's key received whole: provisional", T_KEY,
        bytes([K_STATE]) + kg.encode_set(merged),
        kg.make_bundle(example("at-rest/space/merged-key")), space, label="key/state")
    add("a body key handed in a unit", T_KEY, bytes([K_BODY]) + example("at-rest/space/event"),
        bytes([BODY_HANDED]) + example("at-rest/space/body-key") + unit_id, space,
        label="key/body")
    add("a gap key", T_KEY, bytes([K_GAP, 1]) + kg.encode_set([example("at-rest/space/gap")]),
        kg.make_bundle(example("at-rest/space/gap-key")), space, label="key/gap")
    add("the unit in the outbox, not yet durable", T_OUTBOX,
        device_id + (1).to_bytes(8, "big"), unit_id, space)
    peer = example("at-rest/peer")
    add("a peer's acknowledged heads", T_ACK, peer, cbor([unit_id]), space)
    add("a peer's listing, cached", T_LISTING, peer,
        cbor({1: b"the listing as the peer served it", 2: 86400}), space)
    add("the log's state: the last completed sync", T_STATE, b"", cbor({3: reading}), space)
    add("the log's state: a leave request sent, with the grants it named", T_STATE, b"",
        cbor({3: reading, 4: [example("at-rest/space/event")]}), space, label="state/left",
        note="admission.md: Left outlasts a restart")
    add("the log's state: the person's personal space", T_STATE, b"", cbor({5: 1}), space,
        label="state/personal", note="identity.md: the personal space, known after a restart")
    add("the log's state: a claim begun, not signed", T_STATE, b"",
        cbor({6: example("at-rest/space/invite-entry")}), space, label="state/claiming",
        note="ext-invite-links.md: a log that names a claim with no claim record is forgotten "
             "at load")
    attribution = [[0, device_id, "Carol's laptop"], [1, example("at-rest/frozen/person"),
                                                       "Carol"]]
    add("a unit of a forgotten past, its verdict and its author's capabilities frozen",
        T_EVENT, unit_id, cbor({1: unit["signed"], 2: S_VALID, 3: F_VERIFIED,
                                6: [["comment", 0], ["comment", 1], ["suggest", 1]],
                                7: attribution}), space,
        label="event/frozen",
        note="units.md, \"The past of a kept checkpoint\": the capabilities its author held "
             "at its place, which its adapter reads, never those of a later place; its "
             "attribution there, the device and the person it wrote through with their labels "
             "at that place, which its history shows, never the current labels")
    add("a unit of a forgotten past whose content its adapter refused, still attributed",
        T_EVENT, unit_id, cbor({1: unit["signed"], 2: S_REFUSED, 3: F_VERIFIED,
                                4: "LoroOverlap", 6: [],
                                7: [[1, example("at-rest/frozen/person")]]}), space,
        label="event/frozen-refused",
        note="roster.md, section 3.11: a unit the write rule admits is attributed whatever its "
             "adapter made of its content; here a member with no label at its place")
    add("a unit of a forgotten past that the write rule voids, with what voids it",
        T_EVENT, unit_id, cbor({1: unit["signed"], 2: S_REFUSED, 3: F_VERIFIED,
                                4: "NotAWriter", 6: [],
                                8: [example("at-rest/frozen/voider")]}), space,
        label="event/frozen-void",
        note="roster.md, section 3.14: attributed to no member; the events that void it, "
             "which are some, so its author re-submits it once it writes again")
    add("an event kept alone, never judged", T_EVENT, unit_id,
        cbor({1: unit["signed"], 2: S_ALONE, 3: F_VERIFIED}), space, label="event/alone",
        note="state 6: an event a log that forgot keeps without judging it, such as a "
             "list's first event or an add its kept record names (identity.md)")
    kept = example("at-rest/space/kept-checkpoint")
    s1, s2 = example("at-rest/stream/one")[:16], example("at-rest/stream/two")[:16]
    s1, s2 = min(s1, s2), max(s1, s2)
    add("the log's state: the incarnations this device expressed again", T_STATE, b"",
        cbor({3: reading, 8: [[s1, 3], [s1, 7], [s2, 2]]}), space, label="state/expressed",
        note="units.md, \"Re-submission\": each a Loro incarnation of this device's own whose "
             "refused units it does not re-submit, having written their text again")
    admins = sorted([[example(f"at-rest/erasing/{n}/device"),
                      xwing.xwing_public_key(example(f"at-rest/erasing/{n}/xwing"))]
                     for n in ("one", "two")])
    add("the log's state in the residue of the device's own erasure", T_STATE, b"",
        cbor({9: admins}), space, label="state/erasing",
        note="peers.md, \"A device's own erasure\": the administering devices of its view at "
             "the drop, to which it sends a welcome request when a peer answers that the "
             "erasure is late")
    add("the log's state: a space fetched from peers before its mark is read", T_STATE, b"",
        cbor({10: 1}), space, label="state/fetches",
        note="ext-unhosted-spaces.md, \"Before the genesis\": the device presents the space to "
             "the peers it fetches it from again after a restart, until it reads the mark")
    add("the key-set statement this device wrote in the space", T_KEY_SET_WRITTEN, b"",
        cbor({1: 1}), space, label="key-set-written",
        note="crypto.md, 2.7 Key sets, \"How often\": the seq of the latest statement of "
             "this device that a unit of its carries in the space; a table of its own, which "
             "a reader that does not know it never scans")
    add("the log's state: the kept checkpoint of a log that forgot", T_STATE, b"",
        cbor({3: reading, 7: kept}), space, label="state/kept",
        note="roster.md, section 3.15.6: the event ID of the kept checkpoint")
    add("a dropped space event, held and forgotten", T_DROPPED,
        example("at-rest/space/dropped"), cbor({1: D_HELD, 2: 1}), space,
        label="dropped/held",
        note="roster.md, section 3.15.6: the ID of an event it dropped, and its kind")
    add("a dropped space event that a kept event cites, with its height", T_DROPPED,
        example("at-rest/space/dropped-parent"), cbor({1: D_HELD, 2: 1, 3: 41}), space,
        label="dropped/height",
        note="events.md, \"Placement and order\": the height of a dropped parent of an event "
             "the log keeps of its kept checkpoint's past, so that the kept event is placed at "
             "the height it was judged at; author and seq are not kept")
    gave_cut = example("at-rest/space/dropped-gave-cut")
    add("a dropped space event that gives nothing, with its record", T_DROPPED,
        example("at-rest/space/dropped-gave-none"), cbor({1: D_HELD, 2: 1, 4: []}), space,
        label="dropped/gave-none",
        note="events.md, 3.11 Cuts, \"A parent the replica dropped\": key 4, what the event "
             "gives an event that names it as a parent, as the device read it when it dropped "
             "it; empty for one that hands down nothing")
    add("a dropped event that a kept event cites, with its height and what it gave",
        T_DROPPED, example("at-rest/space/dropped-gave"),
        cbor({1: D_HELD, 2: 4, 3: 41, 4: [gave_cut]}), space, label="dropped/gave",
        note="events.md, 3.11 Cuts: the cuts it hands down, all it declares")
    dropped_cp = example("at-rest/space/dropped-checkpoint")
    add("a dropped checkpoint, which gives itself", T_DROPPED, dropped_cp,
        cbor({1: D_HELD, 2: 1, 4: [dropped_cp]}), space, label="dropped/checkpoint",
        note="events.md, 3.11 Cuts: a checkpoint gives itself, and what it declares is "
             "reached through its envelope, which the device keeps")
    add("a parent a peer answered Missing for, at a newcomer", T_DROPPED,
        example("at-rest/space/missing"), cbor({1: D_MISSING}), space, label="dropped/missing",
        note="roster.md, \"Starting from a checkpoint\": counted as dropped")
    add("an object the application keeps", T_RETENTION, obj["id"],
        retention_value(R_KEPT), space, label="retention/kept",
        note="at-rest.md, \"Retention\": state 1, never dropped by the device itself")
    add("a cached object, with its last read", T_RETENTION,
        example("at-rest/space/cached-object"), retention_value(R_CACHED, 86400 + 4000),
        space, label="retention/cached",
        note="state 2: the timeline's T of the last read, 90,400, rounded down to a "
             "multiple of 3,600")
    add("a cached object whose last read is no multiple of 3,600", T_RETENTION,
        example("at-rest/space/cached-unrounded"), cbor({1: R_CACHED, 2: 90401}), space,
        label="retention/unrounded",
        note="a reader accepts any unsigned integer in key 2: the rounding is the writer's")
    add("an object this device put, which no peer is known to hold", T_RETENTION,
        example("at-rest/space/put-object"), retention_value(R_PUT), space,
        label="retention/put",
        note="state 3: kept until an always-on peer holds the object and has "
             "acknowledged a unit that names it, then cached")
    add("an object this device put, which the application asked to keep", T_RETENTION,
        example("at-rest/space/put-kept-object"), retention_value(R_PUT, keep=True), space,
        label="retention/put-kept",
        note="state 3 with key 3: kept until an always-on peer holds the object and has "
             "acknowledged a unit that names it, and kept by a record of state 1 from then on")
    add("a checkpoint's record object key, handed by a snapshot", T_KEY,
        bytes([K_RECORD]) + kept, bytes([BODY_HANDED]) + example("at-rest/space/record-key"),
        space, label="key/record",
        note="units.md, \"The space snapshot\": the key a newcomer reads the record with")
    add("an administrator pseudonym, enrolled", T_PSEUDONYM,
        slot_reference(example("at-rest/slot-c"), 0, example("at-rest/slot-maker")),
        cbor({2: example("at-rest/pseudonym/ed25519"), 3: example("at-rest/pseudonym/mldsa")}),
        space, note="the item is peers.md's slot reference [c, index, maker]")
    entry = example("at-rest/invite-entry")
    secret = example("at-rest/invite-secret")
    add("an invite this device made", T_INVITE, entry, space + entry + secret, space,
        note="ext-invite-links.md: space ID || invite entry || secret")
    claim = add("a link this device claimed", T_CLAIM, entry, space + entry + secret, space,
                note="kept until a peer or member holds the successor")
    add("a sender's replay window", T_REPLAY, example("at-rest/sender"),
        (5).to_bytes(8, "big") + (40).to_bytes(8, "big") + (0xFF).to_bytes(8, "big"), space,
        note="ext-ephemeral.md's replay window")
    add("a list member this device vouches for in the space", T_VOUCHED,
        example("at-rest/vouched"), example("at-rest/vouched/person"), space,
        note="ext-recovery-agent.md: the item is the list member's device ID, "
             "the value its person ID")
    add("where this device last reached a member", T_ENDPOINT, example("at-rest/sender"),
        cbor({1: 1, 2: 1, 3: device("at-rest/endpoint").identity,
              5: [bytes([127, 0, 0, 1]) + (47768).to_bytes(2, "big")]}), space,
        note="transport.md, \"Reconnecting\": the item is the member's device ID, "
             "the value a member ticket's CBOR, which the device reads when it dials")
    add("the next key a member announced", T_ANNOUNCED, example("at-rest/sender"),
        ed25519_public(example("at-rest/announced")), space,
        note="ext-next-endpoints.md: the item is the member's device ID, the value the "
             "next member endpoint key it announced")
    add("a welcome waiting for a member connection", T_WELCOME, example("at-rest/newcomer"),
        cbor({1: example("at-rest/welcome/event"), 2: b"a sealed welcome", 3: 86400}), space,
        label="welcome/waiting",
        note="admission.md, \"A welcome that waits\": the item is the newcomer's device ID; "
             "deposited nowhere yet")
    add("a welcome deposited at two peers", T_WELCOME, example("at-rest/newcomer/deposited"),
        cbor({1: example("at-rest/welcome/event"), 2: b"a sealed welcome", 3: 90000,
              4: [["https://other.example", 608400, 4], ["https://peer.example", 90000, 1]]}),
        space, label="welcome/deposited",
        note="key 4: each peer's origin, the T of its latest deposit and the count of deposits "
             "there, strictly ascending by origin, each put in the commit that keeps its "
             "deposit; four deposits at the first peer, so none more there")
    leave_item = (bytes([1]) + (0x647A).to_bytes(2, "big")
                  + example("at-rest/leave/item")[:16] * 70 + bytes(48))
    assert len(leave_item) == MIN_MAILBOX_ITEM + 32
    leave_admins = sorted([example("at-rest/leave/administrator/1"),
                           example("at-rest/leave/administrator/2")])
    own = [0, device_id]
    add("a leave request kept for one administering device", T_LEAVE,
        example("at-rest/leave/request")[:16],
        cbor({1: [[leave_admins[0], leave_item]], 2: 86400, 4: own}), space, label="leave/one",
        note="admission.md, 3.17 Leave requests, \"How the leaver sends\": the item is the "
             "request ID; key 1 the request sealed to each administering device, as a device "
             "mailbox item, which this device hands over member connections; key 4 its own "
             "device member, which the request names")
    add("a leave request kept for two administering devices", T_LEAVE,
        example("at-rest/leave/request/two")[:16],
        cbor({1: [[leave_admins[0], leave_item], [leave_admins[1], leave_item]], 2: 86400,
              4: [1, example("at-rest/leave/person")]}), space,
        label="leave/two", note="key 1 is strictly ascending by device ID; key 4 its person")
    add("a leave request acted on", T_LEAVE, example("at-rest/leave/request/done")[:16],
        cbor({2: 86400, 3: 1, 4: own}), space, label="leave/done",
        note="\"When the items end\": an acknowledgement came, or the roster no longer holds "
             "the grants; the record keeps no item, and still names its member")
    declined_space = example("at-rest/declined/space")
    for row in declined_rows(device_id, leave_item, leave_admins):
        add(row[0], T_DECLINED, declined_space, cbor(row[1]), label=row[2], note=row[3])
    add("a space held for the application", T_HOLD, b"", cbor({1: 172800}), held_space,
        label="hold/space",
        note="admission.md, \"A welcome held for the application\": key 1 the T at which "
             "the device held the space")
    add("a space held for the application that was on the forgotten list", T_HOLD, b"",
        cbor({1: 172800, 2: 1}), held_space, label="hold/forgotten",
        note="key 2: the space was on the forgotten list as it was held, and left it then; "
             "a new grant brought it back")
    add("a log a held space's snapshot carried, held with it", T_HOLD, b"",
        cbor({1: 172800, 3: held_space}), carried_log, label="hold/carried",
        note="key 3: the held space, accepted or forgotten with this log")
    add("the space's peers and its home peer", T_PEERS, b"",
        cbor({1: ["https://peer.example", "https://other.example"],
              2: "https://home.example"}), space,
        note="admission.md, \"The welcome\": the hints a welcome named or a peer granted; "
             "ext-libraries.md: the home peer the issuer returned")
    add("a hosted space's record", T_HOST, b"peer/entries", b"the peer role's own bytes",
        space)
    notice_space = example("at-rest/notice/space")
    notice_grants = sorted([example("at-rest/notice/grant/1"), example("at-rest/notice/grant/2")])
    add("a decline notice this device took, naming one grant", T_NOTICE,
        example("at-rest/notice/id/one")[:16],
        cbor({1: notice_space, 2: notice_grants[:1], 3: 172800, 4: 1_795_132_800}),
        label="notice/one",
        note="admission.md, \"The person's other devices\": the item is the notice ID; key 1 "
             "the space, key 2 the person's grants it names, key 3 the T at which the device "
             "took it, key 4 its expires_at")
    add("a decline notice this device took, naming two grants", T_NOTICE,
        example("at-rest/notice/id/two")[:16],
        cbor({1: notice_space, 2: notice_grants, 3: 259200, 4: 1_795_219_200}),
        label="notice/two", note="key 2 is strictly ascending")
    add("a decline notice whose taking forgot the held space", T_NOTICE,
        example("at-rest/notice/id/forgot")[:16],
        cbor({1: notice_space, 2: notice_grants[:1], 3: 345600, 4: 1_795_305_600,
              5: NOTICE_FORGOT}),
        label="notice/forgot",
        note="key 5 of 1: the device opens and forgets a log of kind 4 of the space held no "
             "later than key 3")
    add("a decline notice whose taking put the space on the forgotten list", T_NOTICE,
        example("at-rest/notice/id/listed")[:16],
        cbor({1: notice_space, 2: notice_grants[:1], 3: 432000, 4: 1_795_392_000,
              5: NOTICE_LISTED}),
        label="notice/listed", note="key 5 of 2")
    add("a space a decline notice put on the forgotten list", T_FORGOTTEN,
        example("at-rest/forgotten/space/noticed"),
        cbor({1: [example("at-rest/forgotten/person-grant")], 2: 432000, 5: 1}),
        label="forgotten/noticed",
        note="admission.md, \"The forgotten list\": key 5, an entry a notice made that no "
             "welcome has confirmed, with the notice's key 4 as its one grant")
    key_set_device = example("at-rest/key-set/device")
    key_set_first = {1: 1, 2: example("at-rest/key-set/statement/1"),
                     4: example("at-rest/key-set/continuity")}
    add("a pin of another device's key-set statement at seq 1", T_KEY_SET, key_set_device,
        cbor(key_set_first), label="key-set/first",
        note="crypto.md, \"Key-set pins\": the item is the device ID; key 1 the pinned "
             "statement's seq, key 2 its statement ID, key 4 the SHA-256 of the continuity key "
             "its entry of code 4 binds; no key 3 at seq 1")
    add("a pin at seq 2, with the statement's prev", T_KEY_SET,
        example("at-rest/key-set/device/2"),
        cbor({1: 2, 2: example("at-rest/key-set/statement/2"),
              3: example("at-rest/key-set/statement/1"),
              4: example("at-rest/key-set/continuity")}),
        label="key-set/second", note="key 3, the statement's prev, exactly when key 1 is above 1")
    key_set_conflicts = [
        [1, example("at-rest/key-set/conflict/1"), example("at-rest/key-set/conflict/space/1")],
        [2, example("at-rest/key-set/conflict/2"), example("at-rest/key-set/conflict/space/2")]]
    add("a pin with the two conflicts found since", T_KEY_SET,
        example("at-rest/key-set/device/3"), cbor({**key_set_first, 5: key_set_conflicts}),
        label="key-set/conflicts",
        note="key 5, the first valid statements of the device that contradicted the pin, in the "
             "order found, each its seq, its statement ID and the space whose event carried it")

    # Refusals (at-rest.md, "Opening a record").
    addr_u, rec_u = unit_rec["address"], unit_rec["record"]
    addr_h = head["address"]
    other_log = example("at-rest/other-space")
    bad_value = store.seal(T_EVENT, unit_id, b"\x00", space, "bad-value")
    lying = seal_record(L, addr_u, example("at-rest/other-event"), unit_value,
                        example("at-rest/browser/nonce/lying")[:24])
    wrong_space = seal_record(L, claim["address"], entry, other_log + entry + secret,
                              example("at-rest/browser/nonce/wrong-space")[:24])
    head_under_log = seal_record(L, addr_h, b"", head_value(store_id, 2, tips),
                                 example("at-rest/browser/nonce/head-under-log")[:24])
    record_refusals = []

    def refuse(name, addr, record, log_id, reason, log_key=None):
        k = store.log_keys.get(log_id) if log_key is None and log_id is not None else log_key
        record_refusals.append({"name": name, "address": h(addr), "record": h(record),
                                "log": None if log_id is None else h(log_id),
                                "log_key": None if k is None else h(k),
                                "error": _expect(open_record, s, k, addr, record, log_id),
                                "reason": reason})

    refuse("moved to another event's address",
           address(s, L, T_EVENT, example("at-rest/other-event"), space), rec_u, space,
           "the address is associated data")
    refuse("opened under another log's key", addr_u, rec_u, space,
           "each log's records are sealed under its own key",
           log_key=example("at-rest/other-log-key"))
    refuse("a log's record opened under another log's scope", addr_u, rec_u, other_log,
           "the scope tag names the log")
    refuse("a log's table under the device-wide scope", DEVICE_SCOPE + addr_u[16:], rec_u, None,
           "event records belong to a log")
    refuse("an unknown table", addr_u[:16] + b"\x7f" + addr_u[17:], rec_u, space,
           "only the tables of at-rest.md")
    refuse("a changed ciphertext byte", addr_u, _flip(rec_u, len(rec_u) - 3), space,
           "the AEAD fails")
    refuse("an unknown version", addr_u, b"\x02" + rec_u[1:], space,
           "a reader never guesses at a version it does not know")
    refuse("shorter than any record", addr_u, rec_u[:MIN_RECORD - 1], space,
           "41 bytes of overhead and a 4-byte item length")
    refuse("an item that is not the address's", addr_u, lying["record"], space,
           "the item's tag must equal the address's")
    refuse("an event record whose value does not parse", bad_value["address"],
           bad_value["record"], space, "each table's value parses exactly")
    for name, table, value, label, reason in (
            ("a state with no incarnation expressed again", T_STATE, cbor({8: []}),
             "expressed-empty", "key 8 is absent when there are none"),
            ("a state whose incarnations expressed again are out of order", T_STATE,
             cbor({8: [[bytes(15) + b"\x02", 1], [bytes(15) + b"\x01", 1]]}),
             "expressed-unordered", "key 8 is strictly ascending by stream then incarnation"),
            ("a frozen unit with both an attribution and voiding events", T_EVENT,
             cbor({1: unit["signed"], 2: S_REFUSED, 3: F_VERIFIED, 4: "NotAWriter", 6: [],
                   7: [[1, example("at-rest/frozen/person")]],
                   8: [example("at-rest/frozen/voider")]}),
             "attribution-and-voiders", "key 7 is for a unit the write rule admits, key 8 for "
             "one it voids"),
            ("a frozen attribution out of order", T_EVENT,
             cbor({1: unit["signed"], 2: S_VALID, 3: F_VERIFIED, 6: [],
                   7: [[1, example("at-rest/frozen/person")], [0, device_id]]}),
             "attribution-unordered", "key 7 is strictly ascending by type then ID"),
            ("a frozen attribution with an empty label", T_EVENT,
             cbor({1: unit["signed"], 2: S_VALID, 3: F_VERIFIED, 6: [],
                   7: [[0, device_id, ""]]}),
             "attribution-empty-label", "a label is 1 to 64 bytes of UTF-8"),
            ("an erasing state beside another key", T_STATE,
             cbor({3: {1: 1, 2: 1}, 9: admins}), "erasing-not-alone",
             "key 9 is a residue's, alone"),
            ("a state whose route from peers is not 1", T_STATE,
             cbor({10: 0}), "fetches-not-one", "key 10, when present, is the unsigned integer 1"),
            ("a state with a key 11", T_STATE, cbor({3: {1: 1, 2: 1}, 11: 1}),
             "state-key-11", "keys 1 to 10 only"),
            ("a key_set_written record at seq 0", T_KEY_SET_WRITTEN, cbor({1: 0}),
             "key-set-written-zero", "key 1 is a seq, at least 1"),
            ("a key_set_written record whose seq is a byte string", T_KEY_SET_WRITTEN,
             cbor({1: b"\x01"}), "key-set-written-bytes", "key 1 is an unsigned integer"),
            ("a key_set_written record with no seq", T_KEY_SET_WRITTEN, cbor({}),
             "key-set-written-empty", "key 1 is present"),
            ("a key_set_written record with an unknown key", T_KEY_SET_WRITTEN,
             cbor({1: 1, 2: 1}), "key-set-written-unknown-key", "key 1 only"),
            ("a dropped record of origin 2 with a height", T_DROPPED,
             cbor({1: D_MISSING, 3: 41}), "missing-height",
             "key 3 is a dropped parent's height, from 1, and only with origin 1"),
            ("a dropped record with height 0", T_DROPPED, cbor({1: D_HELD, 2: 1, 3: 0}),
             "height-0", "key 3 is a dropped parent's height, from 1, and only with origin 1"),
            ("a dropped record of origin 2 with what it gave", T_DROPPED,
             cbor({1: D_MISSING, 4: []}), "missing-gave", "key 4 only with origin 1"),
            ("a dropped record whose gift is not an array", T_DROPPED,
             cbor({1: D_HELD, 2: 1, 4: example("at-rest/space/dropped-gave-cut")}),
             "gave-not-array", "key 4 is an array of event IDs"),
            ("a dropped record that gave five IDs", T_DROPPED,
             cbor({1: D_HELD, 2: 1, 4: sorted(example(f"at-rest/space/gave/{n}")
                                              for n in range(5))}),
             "gave-five", "key 4 holds at most 4 event IDs"),
            ("a dropped record whose gift is not ascending", T_DROPPED,
             cbor({1: D_HELD, 2: 1, 4: sorted((example(f"at-rest/space/gave/{n}")
                                               for n in range(2)), reverse=True)}),
             "gave-unsorted", "key 4 is strictly ascending"),
            ("a dropped record whose gift names an ID twice", T_DROPPED,
             cbor({1: D_HELD, 2: 1, 4: [example("at-rest/space/gave/0")] * 2}),
             "gave-twice", "key 4 is strictly ascending"),
            ("a dropped record whose gift holds a short ID", T_DROPPED,
             cbor({1: D_HELD, 2: 1, 4: [example("at-rest/space/gave/0")[:31]]}),
             "gave-short", "key 4's elements are 32-byte event IDs"),
            ("a retention record of an unknown state", T_RETENTION, cbor({1: 4, 2: 86400}),
             "retention-state", "state 1 is kept, state 2 cached and state 3 put"),
            ("a put object's retention record with a last read", T_RETENTION,
             cbor({1: R_PUT, 2: 86400}), "retention-put-read",
             "key 2 is present exactly with state 2"),
            ("a kept object's retention record with a last read", T_RETENTION,
             cbor({1: R_KEPT, 2: 86400}), "retention-kept-read",
             "key 2 is present exactly with state 2"),
            ("a cached object's retention record without a last read", T_RETENTION,
             cbor({1: R_CACHED}), "retention-cached-unread",
             "key 2 is present exactly with state 2"),
            ("a kept object's retention record with key 3", T_RETENTION,
             cbor({1: R_KEPT, 3: 1}), "retention-kept-keep",
             "key 3 is present only with state 3"),
            ("a cached object's retention record with key 3", T_RETENTION,
             cbor({1: R_CACHED, 2: 86400, 3: 1}), "retention-cached-keep",
             "key 3 is present only with state 3"),
            ("a put object's retention record with a key 3 of 0", T_RETENTION,
             cbor({1: R_PUT, 3: 0}), "retention-put-keep-0",
             "key 3, when present, is the unsigned integer 1"),
            ("a put object's retention record with a key 3 of 2", T_RETENTION,
             cbor({1: R_PUT, 3: 2}), "retention-put-keep-2",
             "key 3, when present, is the unsigned integer 1"),
            ("a retention record with no state", T_RETENTION, cbor({2: 86400}),
             "retention-stateless", "key 1 is present"),
            ("a welcome record with no time it was kept", T_WELCOME,
             cbor({1: example("at-rest/welcome/event"), 2: b"a sealed welcome"}),
             "welcome-since", "keys 1 to 3 are present"),
            ("a welcome record with an empty welcome", T_WELCOME,
             cbor({1: example("at-rest/welcome/event"), 2: b"", 3: 86400}),
             "welcome-empty", "the welcome is 1 to 262,144 bytes"),
            ("a welcome record with no peer in key 4", T_WELCOME,
             cbor({1: example("at-rest/welcome/event"), 2: b"a sealed welcome", 3: 86400,
                   4: []}),
             "welcome-no-peer", "key 4 is absent when the welcome was deposited nowhere"),
            ("a welcome record whose peers are out of order", T_WELCOME,
             cbor({1: example("at-rest/welcome/event"), 2: b"a sealed welcome", 3: 86400,
                   4: [["https://peer.example", 86400, 1], ["https://other.example", 86400, 1]]}),
             "welcome-unordered", "key 4 is strictly ascending by the origins' bytes"),
            ("a welcome record that names a peer twice", T_WELCOME,
             cbor({1: example("at-rest/welcome/event"), 2: b"a sealed welcome", 3: 86400,
                   4: [["https://peer.example", 86400, 1], ["https://peer.example", 90000, 2]]}),
             "welcome-twice", "key 4 is strictly ascending by the origins' bytes"),
            ("a welcome record whose peer has no time of deposit", T_WELCOME,
             cbor({1: example("at-rest/welcome/event"), 2: b"a sealed welcome", 3: 86400,
                   4: ["https://peer.example"]}),
             "welcome-peer-untimed", "each entry of key 4 is an origin, a T and a count"),
            ("a welcome record whose peer has no count of deposits", T_WELCOME,
             cbor({1: example("at-rest/welcome/event"), 2: b"a sealed welcome", 3: 86400,
                   4: [["https://peer.example", 86400]]}),
             "welcome-peer-uncounted", "each entry of key 4 is an origin, a T and a count"),
            ("a welcome record whose peer has a count of 0", T_WELCOME,
             cbor({1: example("at-rest/welcome/event"), 2: b"a sealed welcome", 3: 86400,
                   4: [["https://peer.example", 86400, 0]]}),
             "welcome-count-0", "a count is 1 to 4"),
            ("a welcome record whose peer has a count of 5", T_WELCOME,
             cbor({1: example("at-rest/welcome/event"), 2: b"a sealed welcome", 3: 86400,
                   4: [["https://peer.example", 86400, 5]]}),
             "welcome-count-5", "a count is 1 to 4"),
            ("a welcome record whose peer is named by bytes", T_WELCOME,
             cbor({1: example("at-rest/welcome/event"), 2: b"a sealed welcome", 3: 86400,
                   4: [[b"https://peer.example", 86400, 1]]}),
             "welcome-peer-bytes", "an origin is text")):
        item = b"" if table in (T_STATE, T_KEY_SET_WRITTEN) else unit_id if table == T_EVENT \
            else example(f"at-rest/space/dropped/{label}")
        bad = store.seal(table, item, value, space, f"refused/{label}")
        refuse(name, bad["address"], bad["record"], space, reason)
    grant = example("at-rest/forgotten/device-grant")
    other = example("at-rest/forgotten/person-grant")
    for name, item, value, label, reason in (
            ("a forgotten record with no grant", None, cbor({1: [], 2: 172800}),
             "forgotten-no-grant", "key 1 names 1 or 2 grants"),
            ("a forgotten record with three grants", None,
             cbor({1: sorted([grant, other, example("at-rest/forgotten/third-grant")]),
                   2: 172800}),
             "forgotten-three-grants", "key 1 names 1 or 2 grants"),
            ("a forgotten record whose grants are out of order", None,
             cbor({1: sorted([grant, other], reverse=True), 2: 172800}),
             "forgotten-unordered", "key 1 is strictly ascending"),
            ("a forgotten record whose grant is not an event ID", None,
             cbor({1: [grant[:31]], 2: 172800}),
             "forgotten-short-grant", "a grant is an event ID, 32 bytes"),
            ("a forgotten record with no time it was forgotten", None, cbor({1: [grant]}),
             "forgotten-since", "keys 1 and 2 are present"),
            ("a forgotten record with an empty key 3", None,
             cbor({1: [grant], 2: 172800, 3: []}),
             "forgotten-no-welcomed", "key 3 is absent when there are none"),
            ("a forgotten record that remembers 17 events", None,
             cbor({1: [grant], 2: 172800,
                   3: [example(f"at-rest/forgotten/delivery/{i}") for i in range(17)]}),
             "forgotten-17", "key 3 names at most 16 events"),
            ("a forgotten record that remembers an event twice", None,
             cbor({1: [grant], 2: 172800,
                   3: [example("at-rest/forgotten/delivery/1")] * 2}),
             "forgotten-twice", "key 3 names no event twice"),
            ("a forgotten record that remembers one of its grants", None,
             cbor({1: [grant], 2: 172800, 3: [grant]}),
             "forgotten-grant-welcomed", "key 3 names none of key 1"),
            ("a forgotten record with an unknown key", None,
             cbor({1: [grant], 2: 172800, 4: 1}),
             "forgotten-unknown-key", "keys 1 to 3 only"),
            ("a forgotten record whose item is not a space ID",
             example("at-rest/forgotten/space")[:31], cbor({1: [grant], 2: 172800}),
             "forgotten-item", "the item is a space ID, 32 bytes"),
            ("a forgotten record whose key 5 is 2", None, cbor({1: [grant], 2: 172800, 5: 2}),
             "forgotten-noticed-2", "key 5 is 1"),
            ("a forgotten record a notice made with two grants", None,
             cbor({1: sorted([grant, other]), 2: 172800, 5: 1}),
             "forgotten-noticed-two", "an entry a notice made names one grant"),
            ("a forgotten record a notice made that remembers an event", None,
             cbor({1: [grant], 2: 172800, 3: [example("at-rest/forgotten/delivery/1")], 5: 1}),
             "forgotten-noticed-welcomed", "an entry a notice made remembers no event")):
        bad = store.seal(T_FORGOTTEN,
                         item if item is not None else example("at-rest/forgotten/space"),
                         value, None, f"refused/{label}")
        refuse(name, bad["address"], bad["record"], None, reason)
    held_space = example("at-rest/held/space")
    for name, item, value, label, reason in (
            ("a hold record with keys 2 and 3", b"", cbor({1: 172800, 2: 1, 3: held_space}),
             "hold-both", "keys 2 and 3 never together"),
            ("a hold record with a key 2 of 2", b"", cbor({1: 172800, 2: 2}),
             "hold-forgotten-2", "key 2, when present, is the unsigned integer 1"),
            ("a hold record whose space is not a space ID", b"",
             cbor({1: 172800, 3: held_space[:31]}),
             "hold-short-space", "key 3 is a space ID, 32 bytes"),
            ("a hold record with no time it was held", b"", cbor({2: 1}),
             "hold-since", "key 1 is present"),
            ("a hold record with an unknown key", b"", cbor({1: 172800, 4: 1}),
             "hold-unknown-key", "keys 1 to 3 only"),
            ("a hold record with an item", held_space, cbor({1: 172800}),
             "hold-item", "the item is empty")):
        bad = store.seal(T_HOLD, item, value, held_space, f"refused/{label}")
        refuse(name, bad["address"], bad["record"], held_space, reason)
    leave_item = (bytes([1]) + (0x647A).to_bytes(2, "big")
                  + example("at-rest/leave/item")[:16] * 70 + bytes(48))
    leave_admins = sorted([example("at-rest/leave/administrator/1"),
                           example("at-rest/leave/administrator/2")])
    request = example("at-rest/leave/request")[:16]
    own = [0, device_id]
    for name, item, value, label, reason in (
            ("a leave record with neither items nor key 3", None, cbor({2: 86400, 4: own}),
             "leave-nothing", "exactly one of keys 1 and 3"),
            ("a leave record with items and key 3", None,
             cbor({1: [[leave_admins[0], leave_item]], 2: 86400, 3: 1, 4: own}),
             "leave-both", "exactly one of keys 1 and 3"),
            ("a leave record with no time it was kept", None,
             cbor({1: [[leave_admins[0], leave_item]], 4: own}), "leave-since",
             "key 2 is present"),
            ("a leave record with no item in key 1", None, cbor({1: [], 2: 86400, 4: own}),
             "leave-no-item", "key 1 holds 1 to 64 entries"),
            ("a leave record with 65 items", None,
             cbor({1: [[d, leave_item] for d in sorted(
                 example(f"at-rest/leave/administrator/{i}") for i in range(1, 66))],
                   2: 86400, 4: own}),
             "leave-65-items", "key 1 holds 1 to 64 entries"),
            ("a leave record whose devices are out of order", None,
             cbor({1: [[leave_admins[1], leave_item], [leave_admins[0], leave_item]], 2: 86400,
                   4: own}),
             "leave-unordered", "key 1 is strictly ascending by device ID"),
            ("a leave record that names a device twice", None,
             cbor({1: [[leave_admins[0], leave_item], [leave_admins[0], leave_item]], 2: 86400,
                   4: own}),
             "leave-twice", "key 1 is strictly ascending by device ID"),
            ("a leave record whose item is too short to be sealed", None,
             cbor({1: [[leave_admins[0], leave_item[:MIN_MAILBOX_ITEM - 1]]], 2: 86400,
                   4: own}),
             "leave-short-item", "an item is 1,139 to 8,192 bytes"),
            ("a leave record whose item is past 8,192 bytes", None,
             cbor({1: [[leave_admins[0], leave_item + bytes(MAX_LEAVE_ITEM)]], 2: 86400,
                   4: own}),
             "leave-long-item", "an item is 1,139 to 8,192 bytes"),
            ("a leave record with a key 3 of 2", None, cbor({2: 86400, 3: 2, 4: own}),
             "leave-done-2", "key 3, when present, is the unsigned integer 1"),
            ("a leave record with no member", None, cbor({2: 86400, 3: 1}),
             "leave-no-member", "key 4 is present"),
            ("a leave record whose member is a space", None,
             cbor({2: 86400, 3: 1, 4: [2, device_id]}),
             "leave-member-type", "key 4's type is 0, a device, or 1, a person"),
            ("a leave record whose member's ID is 31 bytes", None,
             cbor({2: 86400, 3: 1, 4: [0, device_id[:31]]}),
             "leave-member-id", "key 4's ID is 32 bytes"),
            ("a leave record whose item is not a request ID", request + b"\x00",
             cbor({2: 86400, 3: 1, 4: own}), "leave-item", "the item is a request ID, 16 bytes")):
        bad = store.seal(T_LEAVE, item if item is not None else request, value, space,
                         f"refused/{label}")
        refuse(name, bad["address"], bad["record"], space, reason)
    for name, item, value, label, reason in (
            ("an expected record with no time it was named", None, cbor({}),
             "expected-since", "key 1 is present"),
            ("an expected record with an unknown key", None, cbor({1: 259200, 2: 1}),
             "expected-unknown-key", "key 1 only"),
            ("an expected record whose item is not a space ID",
             example("at-rest/expected/space")[:31], cbor({1: 259200}),
             "expected-item", "the item is a space ID, 32 bytes")):
        bad = store.seal(T_EXPECTED,
                         item if item is not None else example("at-rest/expected/space"),
                         value, None, f"refused/{label}")
        refuse(name, bad["address"], bad["record"], None, reason)
    declined_space = example("at-rest/declined/space")
    pending = declined_rows(device_id, leave_item, leave_admins)[0][1]
    ids = [r[0] for r in pending[1]]
    devices = pending[3]
    stranger = example("at-rest/declined/stranger")

    def declined(**changes):
        value = {k: v for k, v in pending.items()}
        for key, val in changes.items():
            k = int(key[1:])
            if val is None:
                value.pop(k, None)
            else:
                value[k] = val
        return cbor(value)
    req = pending[1]
    nothing = [[r[0], r[1], []] for r in req]
    for name, item, value, label, reason in (
            ("a declined record with no request", None, declined(k1=[]),
             "declined-no-request", "key 1 holds 1 or 2 requests"),
            ("a declined record with three requests", None,
             declined(k1=req + [[b"\xff" * 16, [0, stranger], req[0][2]]]),
             "declined-three", "key 1 holds 1 or 2 requests"),
            ("a declined record whose requests are out of order", None,
             declined(k1=[req[1], req[0]]), "declined-unordered",
             "key 1 is strictly ascending by request ID"),
            ("a declined record that names a member twice", None,
             declined(k1=[req[0], [req[1][0], req[0][1], req[1][2]]]), "declined-member-twice",
             "no member twice"),
            ("a declined record with an item for a device key 3 does not list", None,
             declined(k1=[[req[0][0], req[0][1], [[stranger, leave_item]]], req[1]]),
             "declined-unlisted", "each item's device is among key 3's"),
            ("a declined record with no grant", None, declined(k2=[]), "declined-no-grant",
             "key 2 holds 1 to 64 grants"),
            ("a declined record with 65 grants", None,
             declined(k2=sorted(example(f"at-rest/declined/grant/{i}") for i in range(65))),
             "declined-65-grants", "key 2 holds 1 to 64 grants"),
            ("a pending declined record with no devices", None, declined(k3=None),
             "declined-no-devices", "key 3 is present exactly when key 5 is absent"),
            ("a settled declined record that keeps its devices", None,
             declined(k1=nothing, k5=[1, 259200], k6=None), "declined-settled-devices",
             "key 3 is present exactly when key 5 is absent"),
            ("a settled declined record that keeps an item", None,
             declined(k3=None, k5=[2, 259200], k6=None), "declined-settled-item",
             "once key 5 is present no request keeps items"),
            ("a pending declined record with no item", None, declined(k1=nothing),
             "declined-pending-nothing", "while key 5 is absent a request keeps items"),
            ("a declined record with an outcome of 3", None,
             declined(k1=nothing, k3=None, k5=[3, 259200], k6=None),
             "declined-outcome",
             "the outcome is 1, confirmed, or 2, unconfirmed"),
            ("a declined record whose ML-DSA-65 key is 1,951 bytes", None,
             declined(k3=[[d[0], d[1], d[2][:-1], d[3]] for d in devices]),
             "declined-mldsa", "an ML-DSA-65 key is 1,952 bytes"),
            ("a declined record whose devices are out of order", None,
             declined(k3=[devices[1], devices[0]]), "declined-devices-unordered",
             "key 3 is strictly ascending by device ID"),
            ("a declined record with no time it declined", None, declined(k4=None),
             "declined-since", "key 4 is present"),
            ("a settled declined record that keeps its peers", None,
             declined(k1=nothing, k3=None, k5=[1, 259200]), "declined-settled-peers",
             "key 6 is present only while key 5 is absent"),
            ("a declined record with an empty key 6", None, declined(k6=[]),
             "declined-no-peer", "key 6 holds 1 to 8 peers"),
            ("a declined record with nine peers", None,
             declined(k6=[f"https://peer-{i}.example" for i in range(9)]),
             "declined-nine-peers", "key 6 holds 1 to 8 peers"),
            ("a declined record with a peer of 513 bytes", None,
             declined(k6=["https://" + "p" * 505]), "declined-long-peer",
             "a peer is a text of 1 to 512 bytes"),
            ("a declined record whose item is not a space ID", declined_space[:31],
             declined(), "declined-item", "the item is a space ID, 32 bytes")):
        bad = store.seal(T_DECLINED, item if item is not None else declined_space, value, None,
                         f"refused/{label}")
        refuse(name, bad["address"], bad["record"], None, reason)
    unknown_kind = store.seal(T_LOG, example("at-rest/checking/space"),
                              bytes([5]) + example("at-rest/checking/log-key"), None,
                              "refused/log-kind")
    refuse("a log record of an unknown kind", unknown_kind["address"], unknown_kind["record"],
           None, "a log is of kind 1, 2, 3 or 4")
    short = store.seal(T_RETENTION, example("at-rest/space/dropped/retention-item")[:31],
                       retention_value(R_KEPT), space, "refused/retention-item")
    refuse("a retention record whose item is not an object ID", short["address"],
           short["record"], space, "the item is an object ID, 32 bytes")
    refuse("a claim naming another space", claim["address"], wrong_space["record"], space,
           "the value's space ID is the log's")
    refuse("a device-wide record sealed under a log key", addr_h, head_under_log["record"],
           None, "device-wide records are sealed under the store secret's key")
    notice_id = example("at-rest/notice/id/one")[:16]
    notice_ok = {1: notice_space, 2: notice_grants, 3: 172800, 4: 1_795_132_800}

    def noticed(**changes):
        value = dict(notice_ok)
        for key, val in changes.items():
            k = int(key[1:])
            if val is None:
                value.pop(k, None)
            else:
                value[k] = val
        return cbor(value)
    for name, item, value, label, reason in (
            ("a notice record with no space", None, noticed(k1=None), "notice-no-space",
             "keys 1 to 4 are present"),
            ("a notice record whose space is 31 bytes", None, noticed(k1=notice_space[:31]),
             "notice-short-space", "key 1 is a space ID, 32 bytes"),
            ("a notice record with no grant", None, noticed(k2=[]), "notice-no-grant",
             "key 2 holds 1 to 64 grants"),
            ("a notice record with 65 grants", None,
             noticed(k2=sorted(example(f"at-rest/notice/grant/{i}") for i in range(65))),
             "notice-65-grants", "key 2 holds 1 to 64 grants"),
            ("a notice record whose grants are out of order", None,
             noticed(k2=list(reversed(notice_grants))), "notice-unordered",
             "key 2 is strictly ascending"),
            ("a notice record that names a grant twice", None,
             noticed(k2=[notice_grants[0], notice_grants[0]]), "notice-twice",
             "key 2 is strictly ascending"),
            ("a notice record with a grant of 31 bytes", None,
             noticed(k2=[notice_grants[0][:31]]), "notice-short-grant",
             "a grant is an event ID, 32 bytes"),
            ("a notice record with no time it was taken", None, noticed(k3=None),
             "notice-since", "keys 1 to 4 are present"),
            ("a notice record with no expires_at", None, noticed(k4=None),
             "notice-expires", "keys 1 to 4 are present"),
            ("a notice record whose expires_at is not an unsigned integer", None,
             noticed(k4=b"\x01"), "notice-expires-bytes", "key 4 is an unsigned integer"),
            ("a notice record whose key 5 is 0", None, cbor({**notice_ok, 5: 0}),
             "notice-did-0", "key 5 is 1 or 2"),
            ("a notice record whose key 5 is 3", None, cbor({**notice_ok, 5: 3}),
             "notice-did-3", "key 5 is 1 or 2"),
            ("a notice record with an unknown key", None, cbor({**notice_ok, 6: 1}),
             "notice-unknown-key", "keys 1 to 5 only"),
            ("a notice record whose item is not a notice ID", notice_id[:15], noticed(),
             "notice-item", "the item is a notice ID, 16 bytes"),
            ("a notice record whose item is 32 bytes", notice_space, noticed(),
             "notice-item-32", "the item is a notice ID, 16 bytes")):
        bad = store.seal(T_NOTICE, item if item is not None else notice_id, value, None,
                         f"refused/{label}")
        refuse(name, bad["address"], bad["record"], None, reason)

    def pinned(**changes):
        value = dict(key_set_first)
        for key, val in changes.items():
            k = int(key[1:])
            if val is None:
                value.pop(k, None)
            else:
                value[k] = val
        return cbor(value)
    pin_prev = example("at-rest/key-set/statement/0")
    for name, item, value, label, reason in (
            ("a key_set record with no seq", None, pinned(k1=None), "key-set-no-seq",
             "keys 1, 2 and 4 are present"),
            ("a key_set record at seq 0", None, pinned(k1=0), "key-set-seq-0",
             "key 1 is at least 1"),
            ("a key_set record whose seq is a byte string", None, pinned(k1=b"\x01"),
             "key-set-seq-bytes", "key 1 is an unsigned integer"),
            ("a key_set record with no statement ID", None, pinned(k2=None),
             "key-set-no-id", "keys 1, 2 and 4 are present"),
            ("a key_set record whose statement ID is 31 bytes", None,
             pinned(k2=key_set_first[2][:31]), "key-set-short-id",
             "key 2 is a statement ID, 32 bytes"),
            ("a key_set record with a prev at seq 1", None, pinned(k3=pin_prev),
             "key-set-prev-at-1", "key 3 is present exactly when key 1 is above 1"),
            ("a key_set record with no prev at seq 2", None, pinned(k1=2),
             "key-set-no-prev", "key 3 is present exactly when key 1 is above 1"),
            ("a key_set record whose prev is 31 bytes", None, pinned(k1=2, k3=pin_prev[:31]),
             "key-set-short-prev", "key 3 is a statement ID, 32 bytes"),
            ("a key_set record with no continuity key", None, pinned(k4=None),
             "key-set-no-continuity", "keys 1, 2 and 4 are present"),
            ("a key_set record whose continuity key's hash is 48 bytes", None,
             pinned(k4=key_set_first[4] + bytes(16)), "key-set-long-continuity",
             "key 4 is the SHA-256 of the continuity key, 32 bytes"),
            ("a key_set record with an unknown key", None, cbor({**key_set_first, 6: 1}),
             "key-set-unknown-key", "keys 1 to 5 only"),
            ("a key_set record whose key 5 is empty", None, pinned(k5=[]),
             "key-set-no-conflict", "key 5 holds 1 to 8 conflicts"),
            ("a key_set record with nine conflicts", None,
             pinned(k5=[[1, example(f"at-rest/key-set/conflict/many/{i}"), key_set_device]
                        for i in range(9)]),
             "key-set-nine-conflicts", "key 5 holds 1 to 8 conflicts"),
            ("a key_set record whose key 5 is not an array", None, pinned(k5=1),
             "key-set-conflicts-uint", "key 5 is an array of conflicts"),
            ("a key_set record with a conflict at seq 0", None,
             pinned(k5=[[0, key_set_conflicts[0][1], key_set_conflicts[0][2]]]),
             "key-set-conflict-seq-0", "a conflict's seq is at least 1"),
            ("a key_set record with a conflict of two items", None,
             pinned(k5=[key_set_conflicts[0][:2]]),
             "key-set-conflict-short", "a conflict is its seq, statement ID and space ID"),
            ("a key_set record with one statement in two conflicts", None,
             pinned(k5=[key_set_conflicts[0], [2, key_set_conflicts[0][1],
                                               key_set_conflicts[1][2]]]),
             "key-set-conflict-twice", "no statement is in two conflicts"),
            ("a key_set record with a conflict whose space is 31 bytes", None,
             pinned(k5=[[1, key_set_conflicts[0][1], key_set_conflicts[0][2][:31]]]),
             "key-set-conflict-short-space", "a conflict's space ID is 32 bytes"),
            ("a key_set record whose item is 31 bytes", key_set_device[:31], pinned(),
             "key-set-item", "the item is a device ID, 32 bytes")):
        bad = store.seal(T_KEY_SET, item if item is not None else key_set_device, value, None,
                         f"refused/{label}")
        refuse(name, bad["address"], bad["record"], None, reason)

    # The mark, and continuity.
    def mark(gen, sid=store_id, label=""):
        return seal_mark(s, device_id, sid, gen, example(f"at-rest/mark/{label or gen}")[:24])

    head2 = uncbor(head_value(store_id, 2, tips))
    m2, m3 = mark(2), mark(3)
    decisions = []
    for name, mode, hd, mk, note in [
        ("the head and the mark agree", MODE_DEVICE_BOUND, head2, m2, ""),
        ("a store restored from a backup at generation 2; the mark is at 3", MODE_DEVICE_BOUND,
         head2, m3, "the device signed after the backup"),
        ("a crash between writing the mark and committing", MODE_DEVICE_BOUND, head2, m3,
         "counted as a restore; it costs one sync"),
        ("the mark is another store's", MODE_DEVICE_BOUND, head2,
         mark(2, example("at-rest/other-store")[:16], "other"), ""),
        ("no mark in the device-bound slot", MODE_DEVICE_BOUND, head2, None, ""),
        ("a changed mark", MODE_DEVICE_BOUND, head2, _flip(m2, 30), "it does not open"),
        ("the store has no head", MODE_DEVICE_BOUND, None, m2,
         "the device keys exist, so the store was lost"),
        ("mode none", MODE_NONE, head2, None, "every start counts as a restore"),
        ("mode never-restored", MODE_NEVER_RESTORED, head2, None,
         "the application states that its store is never restored from a backup"),
    ]:
        decisions.append({"name": name, "mode": mode,
                          "head_generation": None if hd is None else hd[2],
                          "head_store_id": None if hd is None else h(hd[1]),
                          "mark": None if mk is None else h(mk),
                          "outcome": continuity(mode, hd, mk, s, device_id),
                          **({"note": note} if note else {})})

    # After a restore found with the head at 2 and the mark at 3: g = 4. The
    # head records it, and the device signs only in logs it has synced since.
    after_bytes = head_value(store_id, 4, tips, restored=4, confirmed=[space])
    restored_head = uncbor(after_bytes)
    after = {
        "head": h(after_bytes),
        "mark": h(mark(4)),
        "may_sign": {"the space, synced since": may_sign(restored_head, space),
                     "alice's list, not yet synced": may_sign(restored_head, alice)},
    }
    # A space the device originates after the restore: it writes its own
    # genesis and adds that log to key 5 in the genesis commit, so it may sign
    # there at once; a genesis learned from another party is not added and
    # still waits for a sync (section 3.6, step 2).
    originated = example("at-rest/originated-space")
    learned = example("at-rest/learned-space")
    originated_bytes = head_value(store_id, 4, tips, restored=4, confirmed=[space, originated])
    originated_head = uncbor(originated_bytes)
    after["originated"] = {
        "head": h(originated_bytes),
        "originated_log": h(originated),
        "learned_log": h(learned),
        "may_sign": {"an originated genesis, added in its commit":
                     may_sign(originated_head, originated),
                     "a learned genesis, not added": may_sign(originated_head, learned)},
    }
    revisions = []
    for name, change in [("this revision", lambda m: None),
                         ("no revision", lambda m: m.pop(6)),
                         ("another revision", lambda m: m.__setitem__(6, REVISION + 1))]:
        value = uncbor(head_value(store_id, 2, tips))
        change(value)
        revisions.append({"name": name, "head": h(cbor(value)),
                          "outcome": check_head_revision(value)})
    mark_cases = {
        "store_id": h(store_id), "generation": 2, "device_id": h(device_id),
        "plaintext": h(store_id + (2).to_bytes(8, "big")),
        "aad": h(mark_aad(device_id)), "nonce": h(m2[1:25]), "mark": h(m2),
        "refusals": [
            {"name": name, "device_id": h(dev), "mark": h(mk),
             "error": _expect(open_mark, s, dev, mk)}
            for name, dev, mk in [
                ("an unknown version", device_id, b"\x02" + m2[1:]),
                ("one byte short", device_id, m2[:-1]),
                ("another device's", example("at-rest/other-device"), m2),
                ("a changed byte", device_id, _flip(m2, 40)),
            ]],
    }

    held = _held_vectors(store, space)

    # From a passkey to a record: what the unlock key unlocks.
    output = example(PRF_OUTPUT_LABEL)
    unlock = passkey_unlock_key(alice, output)
    sealed_keys = seal_device_keys(KIND_PASSKEY_UNLOCK, unlock, alice, keys,
                                   example("at-rest/nonce/device-keys/1")[:24])
    opened = open_device_keys(sealed_keys["blob"], KIND_PASSKEY_UNLOCK, unlock, alice, device_id)
    chain = {
        "person_id": h(alice), "prf_output": h(output), "unlock_key": h(unlock),
        "sealed_device_keys": h(sealed_keys["blob"]),
        "store_secret": h(opened["store_secret"]),
        "head_address": h(addr_h), "head_record": h(head["record"]),
        "head_opened": _plain(open_record(opened["store_secret"], None, addr_h, head["record"],
                                          None)["value"]),
    }
    return {
        "construction": "at-rest",
        "version": 1,
        "specification": "at-rest.md",
        "device": {"name": "browser", "keys": _keys_json(keys),
                   **{k: h(v) for k, v in public_keys(keys).items()}},
        "derivations": derivations,
        "sealed_device_keys": sealed_cases,
        "sealed_device_keys_refusals": sealed_refusals,
        "records": rows,
        "record_refusals": record_refusals,
        "mark": mark_cases,
        "continuity": decisions,
        "after_restore": after,
        "head_revisions": revisions,
        "passkey_to_record": chain,
        "held": held,
    }


def _held_vectors(store: "_Store", space: bytes) -> dict:
    """The family `held`: the record, puts from units.json's object
    plaintexts, chunk 1 sealed alone, serves and receives."""
    s = store.s
    L = store.log_keys[space]
    # units.json's objects: its space, state and key reference, so that a
    # held put yields the same bytes.
    S = [units.ROT["A"]]
    key_ref = kg.encode_set(S)
    k = units.state_key(S)
    uspace = units.SPACE
    small = b"an attachment of one chunk"
    big = bytes(range(150))
    plaintexts = [("one chunk", small, units.CHUNK_BYTES, b"attachments/small.bin"),
                  ("three chunks, the chunk size lowered to 64", big, 64, b"attachments/big.bin"),
                  ("empty", b"", units.CHUNK_BYTES, b"attachments/empty.bin")]

    def chunks_json(chunks):
        return [{"index": c["index"], "aad": h(c["aad"]), "nonce": h(c["nonce"]),
                 "sealed": h(c["sealed"])} for c in chunks]

    def records_json(records):
        return [{"table": t, "table_name": TABLES[t][0], "item": h(i), "value": h(v)}
                for t, i, v in records]

    provider = Provider()
    puts, put = [], {}
    for name, plaintext, chunk, token in plaintexts:
        stamp = example(f"at-rest/held/stamp/{token.decode()}")[:16]
        provider.put(token, plaintext, stamp)
        put[name] = put_held(uspace, k, key_ref, provider, token, chunk)
        expected = units.seal_object(uspace, k, key_ref, plaintext, chunk)
        assert put[name]["id"] == expected["id"] and put[name]["header"] == expected["header"]
        assert [c["sealed"] for c in put[name]["chunks"]] == \
            [c["sealed"] for c in expected["chunks"]]
        assert put[name]["locator"] == expected["locator"]
        puts.append({"name": name, "chunk_bytes": chunk, "token": h(token), "stamp": h(stamp),
                     "size": len(plaintext), "plaintext": h(plaintext),
                     "pass_one": {"id": h(put[name]["id"])},
                     "pass_two": {"header": h(put[name]["header"]),
                                  "chunks": chunks_json(put[name]["chunks"]),
                                  "locator": h(put[name]["locator"])},
                     "commit": records_json(put[name]["records"]),
                     "equals": f"units.json objects, case \"{name}\""})
    three = put["three chunks, the chunk size lowered to 64"]
    token, stamp = b"attachments/big.bin", example("at-rest/held/stamp/attachments/big.bin")[:16]

    # Two puts refused as Changed: the file changed between the passes, and
    # the file gone.
    class Changing(Provider):
        """A provider whose file changes after the first stat."""
        def __init__(self, base: Provider, token: bytes, later: tuple):
            super().__init__()
            self.files = dict(base.files)
            self.token, self.later, self.stats = token, later, 0

        def stat(self, token):
            self.stats += 1
            if token == self.token and self.stats > 1:
                self.files[token] = self.later
            return super().stat(token)

    changed = Changing(provider, token, (big + b"!", example("at-rest/held/stamp/changed")[:16]))
    gone = Provider()
    put_refusals = [
        {"name": "the file changed between the passes", "token": h(token),
         "error": _expect(put_held, uspace, k, key_ref, changed, token, 64),
         "reason": "the stamp after pass two is not the one before pass one"},
        {"name": "the file gone", "token": h(token),
         "error": _expect(put_held, uspace, k, key_ref, gone, token, 64),
         "reason": "stat gives none"},
    ]
    assert [r["error"] for r in put_refusals] == ["Changed", "Changed"]

    # The held record of the three-chunk object, sealed and opened.
    rows = []
    for t, item, value in three["records"]:
        label = "held/object/0" if t == T_OBJECT else "held"
        sealed = store.seal(t, item, value, space, label)
        opened = store.open(sealed["address"], sealed["record"], space)
        rows.append({"name": ("the held object's header" if t == T_OBJECT
                              else "the held record: token, size and stamp"),
                     "table": t, "table_name": TABLES[t][0], "log": h(space),
                     "item": h(item), "value": h(value), "opened": _plain(opened["value"]),
                     "address": h(sealed["address"]), "plaintext": h(sealed["plaintext"]),
                     "aad": h(sealed["aad"]), "nonce": h(sealed["nonce"]),
                     "record": h(sealed["record"])})
    oid = three["id"]
    refusals = []
    for name, value, reason in [
        ("a 1,025-byte token", held_value(bytes(1025), 150, stamp), "a token is 1 to 1,024 bytes"),
        ("an empty token", held_value(b"", 150, stamp), "a token is 1 to 1,024 bytes"),
        ("a 65-byte stamp", held_value(token, 150, bytes(65)), "a stamp is 1 to 64 bytes"),
        ("an empty stamp", held_value(token, 150, b""), "a stamp is 1 to 64 bytes"),
        ("a size over 2^40", held_value(token, MAX_OBJECT_SIZE + 1, stamp),
         "the size is 0 to 2^40"),
        ("no stamp", cbor({1: token, 2: 150}), "keys 1 to 3 are required"),
        ("an unknown key", cbor({1: token, 2: 150, 3: stamp, 4: 1}), "keys 1 to 3 only"),
    ]:
        sealed = store.seal(T_HELD, oid, value, space, "held/" + name)
        refusals.append({"name": name, "address": h(sealed["address"]),
                         "record": h(sealed["record"]), "log": h(space), "log_key": h(L),
                         "error": _expect(open_record, s, L, sealed["address"], sealed["record"],
                                          space),
                         "reason": reason})
    assert all(r["error"] == "Malformed" for r in refusals)

    # Chunk 1 of the three-chunk object, sealed alone.
    keys = units.object_keys(k)
    okey = units.object_key(k, oid)
    plain_1 = big[64:128]
    alone = seal_chunk(uspace, keys, okey, oid, 150, 1, plain_1)
    assert alone["sealed"] == three["chunks"][1]["sealed"]
    reseal = {"chunk_bytes": 64, "id": h(oid), "size": 150, "index": 1, "plain": h(plain_1),
              "keys": {n: h(v) for n, v in keys.items()}, "object_key": h(okey),
              "aad": h(alone["aad"]), "nonce": h(alone["nonce"]), "sealed": h(alone["sealed"]),
              "equals": "units.json objects, case \"three chunks, the chunk size lowered to "
                        "64\", chunk 1"}

    # Serves.
    record = {"id": oid, "token": token, "size": 150, "stamp": stamp, "key_ref": key_ref}
    locator = three["locator"]
    serves = []

    def serve(name, files, first, count, note=""):
        p = Provider()
        p.files = files
        got = serve_held(uspace, k, record, locator, p, first, count, 64)
        current = p.stat(token)
        file = None if current is None else {"size": current[0], "stamp": h(current[1]),
                                             "plaintext": h(p.files[token][0])}
        serves.append({"name": name, "first": first, "count": count, "provider": file,
                       "outcome": got["outcome"],
                       **({"chunks": chunks_json(got["chunks"])} if "chunks" in got else {}),
                       **({"step": got["step"]} if "step" in got else {}),
                       **({"note": note} if note else {})})
        return got

    same = {token: (big, stamp)}
    whole = serve("served whole", same, 0, 3, "the ID and the digest are checked in the pass")
    assert [c["sealed"] for c in whole["chunks"]] == [c["sealed"] for c in three["chunks"]]
    one = serve("chunk 1 alone", same, 1, 1)
    assert one["chunks"][0]["sealed"] == three["chunks"][1]["sealed"]
    serve("a changed stamp", {token: (big, example("at-rest/held/stamp/changed")[:16])}, 0, 3,
          "the file was written again")
    serve("a changed size", {token: (big + b"!", stamp)}, 0, 3,
          "stat finds another size under the same stamp")
    flipped = _flip(big, 100)
    serve("a changed byte under an unchanged stamp, served whole", {token: (flipped, stamp)}, 0, 3,
          "only the object ID computed in the pass finds it")
    serve("a changed byte under an unchanged stamp, chunk 1 alone", {token: (flipped, stamp)},
          1, 1, "a partial serve cannot check the ID: the chunk seals, and the receiver's "
                "digest or ID check refuses the object")
    assert [x["outcome"] for x in serves] == ["held", "held", "not held", "not held",
                                               "not held", "held"]

    # Receives.
    header = three["header"]
    sealed_chunks = [c["sealed"] for c in three["chunks"]]
    receives = []

    def receive(name, content_key, object_key, want, chunks, hint=b"", note=""):
        p = Provider()
        try:
            got = receive_held(uspace, content_key, object_key, want, header, chunks, p, hint, 64)
            outcome = {"outcome": "accepted", "token": h(got["token"]), "stamp": h(got["stamp"]),
                       "plaintext": h(got["plaintext"]), "commit": records_json(got["records"])}
        except SpecError as error:
            outcome = {"outcome": "refused", "error": str(error),
                       "writer": "aborted", "commit": []}
        receives.append({"name": name, "with": "k(S)" if content_key is not None else "object key",
                         "locator": h(want), "header": h(header), "hint": h(hint),
                         "chunks": [h(c) for c in chunks], **outcome,
                         **({"note": note} if note else {})})
        return outcome

    got = receive("with k(S), checked by the object ID", k, None, locator, sealed_chunks,
                  b"downloads/big.bin")
    assert got["plaintext"] == h(big)
    got = receive("with the object key alone, checked by the digest", None, okey, locator,
                  sealed_chunks)
    assert got["plaintext"] == h(big)
    got = receive("a changed byte in chunk 1", k, None, locator,
                  [sealed_chunks[0], _flip(sealed_chunks[1], 30), sealed_chunks[2]],
                  note="refused at its chunk, before the digest")
    assert got["error"] == "Decrypt"
    other = oid + sha256(b"another object")
    got = receive("a locator of another digest, with the object key alone", None, okey, other,
                  sealed_chunks, note="every chunk opens; the whole is not what the locator names")
    assert got["error"] == "ObjectMismatch"
    # A writer with k(S) that sealed another plaintext under this object's
    # ID: the chunks open and the digest is the locator's, so only the ID
    # check of a reader with k(S) refuses it.
    lie = big[::-1]
    lied = [seal_chunk(uspace, keys, okey, oid, 150, i, lie[i * 64:(i + 1) * 64])["sealed"]
            for i in range(3)]
    lied_locator = oid + sha256(u32be(len(header)) + header + b"".join(lied))
    got = receive("another plaintext sealed under this ID, with k(S)", k, None, lied_locator, lied,
                  note="a writer that held k(S) lied: the ID over the plaintext is not the "
                       "header's")
    assert got["error"] == "ObjectMismatch"
    got = receive("another plaintext sealed under this ID, with the object key alone", None,
                  okey, lied_locator, lied,
                  note="the object key alone checks only the digest, which the writer chose")
    assert got["plaintext"] == h(lie)

    return {"fixtures": {"space": h(uspace), "content_key": h(k), "key_reference": h(key_ref),
                         "note": "units.json's space and its state [A], so that a held put "
                                 "gives that file's object bytes"},
            "records": rows, "record_refusals": refusals, "puts": puts,
            "put_refusals": put_refusals, "reseal": reseal, "serves": serves,
            "receives": receives}


def self_test() -> None:
    for a in NEW_LABELS:
        for b in NEW_LABELS + [SEALED_DEVICE_KEYS, UNLOCK_KEY_SALT]:
            assert a is b or (not a.startswith(b) and not b.startswith(a)), (a, b)
    assert (PLAINTEXT_BYTES, SEALED_DEVICE_KEYS_BYTES, MIN_RECORD, MARK_BYTES) == (
        129, 235, 45, 65)
    persons = _persons()
    a = at_rest_vectors(persons)
    assert all(len(bytes.fromhex(c["sealed"])) == SEALED_DEVICE_KEYS_BYTES
               and len(bytes.fromhex(c["plaintext"])) == PLAINTEXT_BYTES
               for c in a["sealed_device_keys"])
    errors = {c["name"]: c["error"] for c in a["sealed_device_keys_refusals"]}
    assert errors == {
        "another unlock key": "Decrypt",
        "sealed directly under a kind 2 key, not the key derived from it": "Decrypt",
        "the unlock key the same passkey derives for another person": "Decrypt",
        "a changed ciphertext byte": "Decrypt",
        "a changed device ID in the header": "Decrypt",
        "a changed person ID in the header, not checked by the caller": "Decrypt",
        "another person than the one expected": "WrongPerson",
        "a device member's keys opened as a person's": "WrongPerson",
        "another device than the one expected": "WrongDevice",
        "kind 1 keys opened as kind 2": "WrongKeyKind",
        "the kind byte changed": "Decrypt",
        "kind 1 with a zero person ID": "Malformed",
        "an unknown version": "UnsupportedVersion",
        "an unknown key kind": "Malformed",
        "one byte short": "Malformed",
        "one byte long": "Malformed",
        "keys that do not match the device ID": "Malformed",
        "the device's identity seed with another ML-DSA-65 seed": "Malformed",
        "an unknown layout of the keys inside": "UnsupportedVersion",
    }, errors
    assert {r["table"] for r in a["records"]} == set(TABLES) - {T_HELD}
    assert {r["table"] for r in a["held"]["records"]} == {T_OBJECT, T_HELD}
    assert len(a["held"]["record_refusals"]) == 7
    assert [p["pass_two"]["locator"] for p in a["held"]["puts"]] == [
        h(units.seal_object(units.SPACE, units.state_key([units.ROT["A"]]),
                            kg.encode_set([units.ROT["A"]]), p, c)["locator"])
        for p, c in ((b"an attachment of one chunk", units.CHUNK_BYTES),
                     (bytes(range(150)), 64), (b"", units.CHUNK_BYTES))]
    assert {r["item"][:2] for r in a["records"] if r["table"] == T_KEY} == {
        "01", "02", "03", "04", "05"}
    forgotten = [r["opened"] for r in a["records"] if r["table"] == T_FORGOTTEN]
    assert [sorted(f) for f in forgotten] == [["1", "2"], ["1", "2", "3"], ["1", "2", "5"]], \
        forgotten
    holds = [r["opened"] for r in a["records"] if r["table"] == T_HOLD]
    assert [sorted(o) for o in holds] == [["1"], ["1", "2"], ["1", "3"]], holds
    assert [r["opened"]["kind"] for r in a["records"] if r["table"] == T_LOG] == [
        LOG_SPACE, LOG_LIST, LOG_CHECKING, LOG_HELD]
    welcomes = [r["opened"] for r in a["records"] if r["table"] == T_WELCOME]
    assert [sorted(w) for w in welcomes] == [["1", "2", "3"], ["1", "2", "3", "4"]], welcomes
    declines = [r["opened"] for r in a["records"] if r["table"] == T_DECLINED]
    assert [sorted(o) for o in declines] == [["1", "2", "3", "4", "6"], ["1", "2", "3", "4"],
                                             ["1", "2", "4", "5"], ["1", "2", "4", "5"]], declines
    leaves = [r["opened"] for r in a["records"] if r["table"] == T_LEAVE]
    assert [sorted(o) for o in leaves] == [["1", "2", "4"], ["1", "2", "4"], ["2", "3", "4"]], leaves
    errors = {c["name"]: c["error"] for c in a["record_refusals"]}
    assert errors == {
        "moved to another event's address": "Decrypt",
        "opened under another log's key": "Decrypt",
        "a log's record opened under another log's scope": "Malformed",
        "a log's table under the device-wide scope": "Malformed",
        "an unknown table": "Malformed",
        "a changed ciphertext byte": "Decrypt",
        "an unknown version": "UnsupportedVersion",
        "shorter than any record": "Malformed",
        "an item that is not the address's": "Malformed",
        "an event record whose value does not parse": "Malformed",
        "a state with no incarnation expressed again": "Malformed",
        "a state whose incarnations expressed again are out of order": "Malformed",
        "a frozen unit with both an attribution and voiding events": "Malformed",
        "a frozen attribution out of order": "Malformed",
        "a frozen attribution with an empty label": "Malformed",
        "an erasing state beside another key": "Malformed",
        "a state whose route from peers is not 1": "Malformed",
        "a state with a key 11": "Malformed",
        "a key_set_written record at seq 0": "Malformed",
        "a key_set_written record whose seq is a byte string": "Malformed",
        "a key_set_written record with no seq": "Malformed",
        "a key_set_written record with an unknown key": "Malformed",
        "a log record of an unknown kind": "Malformed",
        "a dropped record of origin 2 with a height": "Malformed",
        "a dropped record with height 0": "Malformed",
        "a dropped record of origin 2 with what it gave": "Malformed",
        "a dropped record whose gift is not an array": "Malformed",
        "a dropped record that gave five IDs": "Malformed",
        "a dropped record whose gift is not ascending": "Malformed",
        "a dropped record whose gift names an ID twice": "Malformed",
        "a dropped record whose gift holds a short ID": "Malformed",
        "a retention record of an unknown state": "Malformed",
        "a kept object's retention record with a last read": "Malformed",
        "a put object's retention record with a last read": "Malformed",
        "a cached object's retention record without a last read": "Malformed",
        "a kept object's retention record with key 3": "Malformed",
        "a cached object's retention record with key 3": "Malformed",
        "a put object's retention record with a key 3 of 0": "Malformed",
        "a put object's retention record with a key 3 of 2": "Malformed",
        "a retention record with no state": "Malformed",
        "a welcome record with no time it was kept": "Malformed",
        "a welcome record with an empty welcome": "Malformed",
        "a welcome record with no peer in key 4": "Malformed",
        "a welcome record whose peers are out of order": "Malformed",
        "a welcome record that names a peer twice": "Malformed",
        "a welcome record whose peer has no time of deposit": "Malformed",
        "a welcome record whose peer has no count of deposits": "Malformed",
        "a welcome record whose peer has a count of 0": "Malformed",
        "a welcome record whose peer has a count of 5": "Malformed",
        "a welcome record whose peer is named by bytes": "Malformed",
        "a forgotten record with no grant": "Malformed",
        "a forgotten record with three grants": "Malformed",
        "a forgotten record whose grants are out of order": "Malformed",
        "a forgotten record whose grant is not an event ID": "Malformed",
        "a forgotten record with no time it was forgotten": "Malformed",
        "a forgotten record with an empty key 3": "Malformed",
        "a forgotten record that remembers 17 events": "Malformed",
        "a forgotten record that remembers an event twice": "Malformed",
        "a forgotten record that remembers one of its grants": "Malformed",
        "a forgotten record with an unknown key": "Malformed",
        "a forgotten record whose item is not a space ID": "Malformed",
        "a forgotten record whose key 5 is 2": "Malformed",
        "a forgotten record a notice made with two grants": "Malformed",
        "a forgotten record a notice made that remembers an event": "Malformed",
        "a leave record with neither items nor key 3": "Malformed",
        "a leave record with items and key 3": "Malformed",
        "a leave record with no time it was kept": "Malformed",
        "a leave record with no item in key 1": "Malformed",
        "a leave record with 65 items": "Malformed",
        "a leave record whose devices are out of order": "Malformed",
        "a leave record that names a device twice": "Malformed",
        "a leave record whose item is too short to be sealed": "Malformed",
        "a leave record whose item is past 8,192 bytes": "Malformed",
        "a leave record with a key 3 of 2": "Malformed",
        "a leave record with no member": "Malformed",
        "a leave record whose member is a space": "Malformed",
        "a leave record whose member's ID is 31 bytes": "Malformed",
        "a leave record whose item is not a request ID": "Malformed",
        "a hold record with keys 2 and 3": "Malformed",
        "a hold record with a key 2 of 2": "Malformed",
        "a hold record whose space is not a space ID": "Malformed",
        "a hold record with no time it was held": "Malformed",
        "a hold record with an unknown key": "Malformed",
        "a hold record with an item": "Malformed",
        "an expected record with no time it was named": "Malformed",
        "an expected record with an unknown key": "Malformed",
        "an expected record whose item is not a space ID": "Malformed",
        "a retention record whose item is not an object ID": "Malformed",
        "a claim naming another space": "Malformed",
        "a declined record with no request": "Malformed",
        "a declined record with three requests": "Malformed",
        "a declined record whose requests are out of order": "Malformed",
        "a declined record that names a member twice": "Malformed",
        "a declined record with an item for a device key 3 does not list": "Malformed",
        "a declined record with no grant": "Malformed",
        "a declined record with 65 grants": "Malformed",
        "a pending declined record with no devices": "Malformed",
        "a settled declined record that keeps its devices": "Malformed",
        "a settled declined record that keeps an item": "Malformed",
        "a pending declined record with no item": "Malformed",
        "a declined record with an outcome of 3": "Malformed",
        "a declined record whose ML-DSA-65 key is 1,951 bytes": "Malformed",
        "a declined record whose devices are out of order": "Malformed",
        "a declined record with no time it declined": "Malformed",
        "a declined record whose item is not a space ID": "Malformed",
        "a settled declined record that keeps its peers": "Malformed",
        "a declined record with an empty key 6": "Malformed",
        "a declined record with nine peers": "Malformed",
        "a declined record with a peer of 513 bytes": "Malformed",
        "a device-wide record sealed under a log key": "Decrypt",
        "a notice record with no space": "Malformed",
        "a notice record whose space is 31 bytes": "Malformed",
        "a notice record with no grant": "Malformed",
        "a notice record with 65 grants": "Malformed",
        "a notice record whose grants are out of order": "Malformed",
        "a notice record that names a grant twice": "Malformed",
        "a notice record with a grant of 31 bytes": "Malformed",
        "a notice record with no time it was taken": "Malformed",
        "a notice record with no expires_at": "Malformed",
        "a notice record whose expires_at is not an unsigned integer": "Malformed",
        "a notice record whose key 5 is 0": "Malformed",
        "a notice record whose key 5 is 3": "Malformed",
        "a notice record with an unknown key": "Malformed",
        "a notice record whose item is not a notice ID": "Malformed",
        "a notice record whose item is 32 bytes": "Malformed",
        "a key_set record with no seq": "Malformed",
        "a key_set record at seq 0": "Malformed",
        "a key_set record whose seq is a byte string": "Malformed",
        "a key_set record with no statement ID": "Malformed",
        "a key_set record whose statement ID is 31 bytes": "Malformed",
        "a key_set record with a prev at seq 1": "Malformed",
        "a key_set record with no prev at seq 2": "Malformed",
        "a key_set record whose prev is 31 bytes": "Malformed",
        "a key_set record with no continuity key": "Malformed",
        "a key_set record whose continuity key's hash is 48 bytes": "Malformed",
        "a key_set record with an unknown key": "Malformed",
        "a key_set record whose key 5 is empty": "Malformed",
        "a key_set record with nine conflicts": "Malformed",
        "a key_set record whose key 5 is not an array": "Malformed",
        "a key_set record with a conflict at seq 0": "Malformed",
        "a key_set record with a conflict of two items": "Malformed",
        "a key_set record with one statement in two conflicts": "Malformed",
        "a key_set record with a conflict whose space is 31 bytes": "Malformed",
        "a key_set record whose item is 31 bytes": "Malformed",
    }, errors
    pins = [r["opened"] for r in a["records"] if r["table"] == T_KEY_SET]
    assert [(o["1"], "3" in o, len(o.get("5", []))) for o in pins] == [
        (1, False, 0), (2, True, 0), (1, False, 2)], pins
    notices = [r["opened"] for r in a["records"] if r["table"] == T_NOTICE]
    assert [len(o["2"]) for o in notices] == [1, 2, 1, 1], notices
    assert [o.get("5") for o in notices] == [None, None, NOTICE_FORGOT, NOTICE_LISTED], notices
    outcomes = [d["outcome"] for d in a["continuity"]]
    assert outcomes == ["Current", "Restored", "Restored", "Restored", "Restored", "Restored",
                        "Restored", "Restored", "Current"], outcomes
    assert a["after_restore"]["may_sign"] == {"the space, synced since": True,
                                              "alice's list, not yet synced": False}
    assert a["after_restore"]["originated"]["may_sign"] == {
        "an originated genesis, added in its commit": True,
        "a learned genesis, not added": False}
    mark_errors = {c["name"]: c["error"] for c in a["mark"]["refusals"]}
    assert mark_errors == {"an unknown version": "UnsupportedVersion",
                           "one byte short": "Malformed",
                           "another device's": "Decrypt",
                           "a changed byte": "Decrypt"}, mark_errors
    assert a["passkey_to_record"]["head_opened"]["2"] == 2
    assert len(bytes.fromhex(a["mark"]["mark"])) == MARK_BYTES
    assert app_key(NONE, b"x") != app_key(NONE, b"y")
    # An empty object's one chunk is 40 bytes, and a part of that size parses.
    assert read_value(T_OBJECT, bytes(32) + (1).to_bytes(4, "big"), bytes(SEALED_CHUNK_MIN),
                      None) == bytes(SEALED_CHUNK_MIN)
    # Retention: only a cached object is dropped for the budget, the one read
    # longest ago first; no record means kept.
    retained = {r["name"]: r["opened"] for r in a["records"] if r["table"] == T_RETENTION}
    assert retained == {"an object the application keeps": {"1": R_KEPT},
                        "a cached object, with its last read": {"1": R_CACHED, "2": 90000},
                        "a cached object whose last read is no multiple of 3,600":
                            {"1": R_CACHED, "2": 90401},
                        "an object this device put, which no peer is known to hold":
                            {"1": R_PUT},
                        "an object this device put, which the application asked to keep":
                            {"1": R_PUT, "3": 1}}
    old, new, kept, legacy, own, put, used, sole = (bytes([i]) * 32 for i in range(8))
    cached = lambda t: read_value(T_RETENTION, old, retention_value(R_CACHED, t), bytes(32))
    records = {new: cached(90400), old: cached(7300), legacy: None, own: cached(0),
               kept: read_value(T_RETENTION, kept, retention_value(R_KEPT), bytes(32)),
               put: cached(1), used: cached(2),
               sole: read_value(T_RETENTION, sole, retention_value(R_PUT), bytes(32))}
    assert evictable(records, {own}, {put}, {used}) == [old, new]
    both = read_value(T_RETENTION, sole, retention_value(R_PUT, keep=True), bytes(32))
    assert evictable({sole: both, old: cached(7300)}, set(), set(), set()) == [old]
    # A put never takes "kept" away, and keeping never takes "put" away.
    put_, kept_, at = {1: R_PUT}, {1: R_KEPT}, {1: R_CACHED, 2: 7200}
    assert retention_after(None, False, "put") == put_
    assert retention_after(None, True, "put") == both == {1: R_PUT, 3: 1}
    assert retention_after(kept_, True, "put") == both
    assert retention_after(at, True, "put") == put_
    assert retention_after(put_, True, "put") == put_
    assert retention_after(both, True, "put") == both
    assert retention_after(put_, True, "keep") == both
    assert retention_after(both, True, "keep") == both
    assert retention_after(at, True, "keep") == kept_ == retention_after(None, False, "keep")
    assert retention_after(put_, True, "held", 7300) == at
    assert retention_after(both, True, "held", 7300) == kept_
    assert retention_after(kept_, True, "held", 7300) == kept_
    for record in (put_, both):
        try:
            retention_after(record, True, "drop")
            raise AssertionError("an object no peer holds was dropped")
        except SpecError as refused:
            assert str(refused) == "NotAllowed"
        assert retention_after(record, True, "drop", peer=False) is None
    assert retention_after(kept_, True, "drop") is None
    # Only the peer that holds the object releases it, by an answer to a
    # question put after it acknowledged a unit that names the object.
    unit, a_, b_ = b"u" * 32, b"a", b"b"
    assert released({a_: {unit}}, {a_: {unit}}, {unit})
    assert not released({a_: set()}, {a_: {unit}}, {unit})
    assert not released({a_: {unit}}, {b_: {unit}}, {unit})
    assert not released({b_: {unit}}, {a_: {unit}}, {unit})
    assert not released({a_: {unit}}, {a_: set()}, {unit})
    assert not released({}, {a_: {unit}}, {unit})
    # A unit names the object by its locator, while it stands.
    here, there, old_, new_ = b"l" * 64, b"l" * 32 + b"m" * 32, b"v" * 32, b"w" * 32
    listed = {old_: [here], new_: [here], unit: [there]}
    assert naming(listed, here, set(), set()) == {old_, new_}
    assert naming(listed, here, {old_}, set()) == {new_}
    assert naming(listed, here, {old_}, {new_}) == set()
    assert not released({a_: {old_}}, {a_: {old_}}, naming(listed, here, {old_}, set()))
    assert released({a_: {old_, new_}}, {a_: {old_, new_}},
                    naming(listed, here, {old_}, set()))
    # Asked at a connection, once the peer acknowledged such a unit, and at
    # upkeep once in PUT_OFFER.
    assert offered(None, False, 0)
    assert offered({"at": 0, "after": False}, True, 1)
    assert not offered({"at": 0, "after": True}, True, PUT_OFFER)
    assert offered({"at": 0, "after": True}, True, PUT_OFFER + 1)
    assert not offered({"at": 0, "after": False}, False, PUT_OFFER)
    assert offered({"at": 0, "after": False}, False, PUT_OFFER + 1)
    assert offered({"at": 0, "after": True}, True, 1, connected=True)
    # A put object that no unit names is put no longer.
    assert not unnamed(listed, {here}, {old_})
    assert unnamed(listed, {here}, {old_, new_})
    assert not unnamed(listed, {here, there}, {old_, new_})
    assert not unnamed(listed, {here}, {old_, new_}, partial=True)
    assert unnamed({}, {here}, set())
    assert retention_after({1: R_PUT}, True, "held", 7300) == {1: R_CACHED, 2: 7200}
    assert not item_ok(T_PSEUDONYM, slot_reference(bytes(32), MAX_SLOT_INDEX, bytes(32)))
    assert item_ok(T_PSEUDONYM, slot_reference(bytes(32), MAX_SLOT_INDEX - 1, bytes(32)))
    assert not item_ok(T_PSEUDONYM, cbor([bytes(32), 0]))
    assert json.dumps(a, sort_keys=True) == json.dumps(at_rest_vectors(persons), sort_keys=True)


if __name__ == "__main__":
    self_test()
    print("at_rest self-test passed")
