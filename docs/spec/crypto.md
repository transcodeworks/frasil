# Cryptography
Protocol 1. Vectors: [crypto.json](vectors/crypto.json).

This document fixes the primitives Frasil uses and their parameters, a
device's keys and its device ID, the checks every public key passes where
it enters, the X-Wing wrap, signature schemes 0 and 2 with anchors and
coverage, the registry of every label, and key sets: a device's continuity
key and the statements that bind further keys to its device ID.
It takes its notation, encoding and error classes from
[overview.md](overview.md). Its key sets (section 2.7 and sections 3.11
and 3.12) also rest on [units.md](units.md)'s system stream,
[roster.md](roster.md)'s rules for strangers' events and checkpoints, and
[identity.md](identity.md)'s passkey members. Every other document
depends on it; it cites them otherwise only to say where its structures
are used.

## 1. Overview

- Frasil defines no primitive of its own. It uses SHA-256, HMAC-SHA256,
  HKDF-SHA256, XChaCha20-Poly1305, Ed25519, X-Wing (ML-KEM-768 with X25519),
  HPKE with X-Wing, and ML-DSA-65; SLH-DSA-SHA2-192s, of which protocol 1
  derives only a device's continuity key and signs nothing but a device's
  check of its own derivation; and, for
  [ext-deposit-tokens.md](ext-deposit-tokens.md) alone, RFC 9497's VOPRF
  over ristretto255.
- Every public key is checked once, where it enters (section 3.4). From then
  on it is a byte string known to be valid, with exactly one encoding, and
  keys are compared by their bytes.
- A device is named by its **device ID**, a hash of its Ed25519 key and of
  a commitment to its ML-DSA-65 and X-Wing keys. The name commits to every
  key the device signs or receives under, so a verifier takes those keys
  from any source and accepts them by their hash.
- Keys are sealed to a recipient only under X-Wing, which stays confidential
  while either ML-KEM-768 or X25519 holds.
- Every signed structure names its scheme. Scheme 0 is Ed25519. Scheme 2 is
  Ed25519 and ML-DSA-65 over the same bytes, both required, and holds while
  either holds. Every authority event and every possession proof uses
  scheme 2.
- Units use scheme 0 until the **classical sunset**, a future protocol
  revision after which a scheme-0 event counts only if a scheme-2 event
  covers it. Anchors give that coverage from protocol 1 on.
- Every hash, MAC, key derivation, AEAD and signature input is separated by
  a label from the registry of section 2.6.
- A device also has a **continuity key**, an SLH-DSA-SHA2-192s key derived
  from its identity seed, and binds it, beside the keys its device ID
  commits to, in a **key-set statement** that it signs under scheme 2 and
  writes as a unit of the system stream, of a system type of its own
  (section 2.7). A replica that verifies a device's statement pins it. In protocol 1 a key
  that only a statement binds gives no authority: the statement records,
  early and verifiably, which further keys a device vouched for while its
  signature keys were sound.

## 2. Formats

### 2.1 Primitives

| Primitive | Specification | In Frasil |
|---|---|---|
| SHA-256 | FIPS 180-4 | 32 bytes out |
| HMAC-SHA256 | RFC 2104 | `HMAC(key, message)`, 32 bytes out, truncated only where a document says |
| HKDF-SHA256 | RFC 5869 | `HKDF(salt, ikm, info)`: extract, then expand to 32 bytes; a salt of `none` is 32 zero bytes. `HKDF-Extract(salt, ikm)` and `HKDF-Expand(prk, info, L)` where a document needs them apart |
| XChaCha20-Poly1305 | draft-irtf-cfrg-xchacha-03, over RFC 8439 | 32-byte key, 24-byte nonce, 16-byte tag after the ciphertext; nonces random unless a document derives them |
| Ed25519 | RFC 8032, section 5.1 (pure Ed25519) | deterministic signing; strict verification (section 3.6) |
| X25519 | RFC 7748 | only as the classical half of X-Wing |
| ML-KEM-768 | FIPS 203 | only inside X-Wing |
| X-Wing | draft-connolly-cfrg-xwing-kem, version 06 | a KEM: 32-byte seed, 1,216-byte public key, 1,120-byte ciphertext, 32-byte shared secret |
| HPKE | RFC 9180, base mode, single shot | KEM `0x647a` (X-Wing), KDF `0x0001` (HKDF-SHA256), AEAD `0x0003` (ChaCha20-Poly1305) |
| ML-DSA-65 | FIPS 204 | pure ML-DSA, never HashML-DSA; empty context; deterministic signing (section 2.5) |
| SLH-DSA-SHA2-192s | FIPS 205 | only a continuity key's key generation (section 2.7); protocol 1 signs and verifies nothing under it but a device's check of its own derivation |
| TLS 1.3 exporter | RFC 8446, section 7.5; RFC 9266 | the channel binding of [transport.md](transport.md), under RFC 9266's label |
| VOPRF | RFC 9497, mode `modeVOPRF`, suite ristretto255-SHA512 | only deposit tokens ([ext-deposit-tokens.md](ext-deposit-tokens.md)), which protect neither confidentiality nor authority |

- **X-Wing.** The public key is the ML-KEM-768 encapsulation key (1,184
  bytes) then the X25519 public key (32); the ciphertext is the ML-KEM
  ciphertext (1,088) then the X25519 one (32). The seed is expanded by
  SHAKE256 into ML-KEM's `d` and `z` and the X25519 secret. Encapsulation
  draws 64 random bytes: ML-KEM's `m`, then the X25519 ephemeral secret.
  X-Wing's combiner is the only place the two shared secrets meet, and HPKE
  uses X-Wing's shared secret as the KEM's. `0x647a` is HPKE's code point
  for MLKEM768-X25519, which is X-Wing.
- **HPKE** is written `HPKE-Seal(pk, info, aad, plaintext) → (enc,
  ciphertext)` and `HPKE-Open(seed, enc, info, aad, ciphertext)`. `enc` is
  1,120 bytes, and the ciphertext is 16 bytes longer than the plaintext.
- **ML-DSA-65** is FIPS 204's parameter set (`q = 8380417`, `(k, l) = (6,
  5)`, `eta = 4`, `tau = 49`, `lambda = 192`, `gamma1 = 2^19`,
  `gamma2 = (q − 1)/32`, `omega = 55`). A key pair is
  `ML-DSA.KeyGen_internal(xi)` (Algorithm 6) from a 32-byte seed `xi`;
  signing is Algorithm 2 and verifying Algorithm 3. The seed is what is
  kept; the expanded secret key is derived when used.
- **SLH-DSA-SHA2-192s** is FIPS 205's parameter set (`n = 24`, `h = 63`,
  `d = 7`, `h' = 9`, `a = 14`, `k = 17`, `lg_w = 4`, `m = 39`), with the
  SHA2 functions of FIPS 205, section 11.2.2 (those of security
  categories 3 and 5). A key pair is
  `slh_keygen_internal(SK.seed, SK.prf, PK.seed)` (Algorithm 18) from three
  24-byte components, which section 2.7 derives; the public key is
  `PK.seed || PK.root`, 48 bytes, the secret key 96 bytes, and a signature
  16,224 bytes. The components' source, the identity seed, is what is
  kept; the secret key is derived when used and never leaves the device.
- **Randomness** comes from the operating system's cryptographically secure
  source. An implementation without a working source MUST refuse to generate
  keys, seal or wrap. The text assumes the source never repeats an output,
  also across a restore of the machine's state: a virtual machine resumed
  from a snapshot, a process image copied or forked after it drew, or a
  device restored from an image. A source that would repeat there is not a
  working source until the platform reseeds it. A store restored from a
  backup is a different case: the machine's source is fresh, and
  [at-rest.md](at-rest.md), "After a restore", says what the device does
  about the values it drew since. A repeated draw costs what the draw is
  for: a nonce repeated under one key voids the AEAD's guarantees for the
  two messages, and a repeated secret makes two keys one.

### 2.2 Sizes

| Value | Bytes |
|---|---|
| Ed25519 seed, public key; signature | 32, 32; 64 |
| X-Wing seed; public key; `enc` | 32; 1,216; 1,120 |
| ML-DSA-65 seed; public key; expanded secret key; signature | 32; 1,952; 4,032; 3,309 |
| SLH-DSA-SHA2-192s components; public key; secret key; signature | 72; 48; 96; 16,224 |
| Scheme-2 signature | 3,373 |
| XChaCha20-Poly1305 nonce; tag | 24; 16 |

### 2.3 A device's keys

A device draws three 32-byte seeds, each independently from its random
source, and keeps them sealed ([at-rest.md](at-rest.md)): the identity seed,
of its Ed25519 **identity key**; the X-Wing seed, of its **X-Wing key**; and
the ML-DSA-65 seed, of its **ML-DSA-65 key**.

- A device MUST NOT derive one of these three seeds from another. Its
  continuity key is the one key it derives, from its identity seed
  (section 2.7). Keys derived from a secret
  a person holds, fetch keys among them, are [identity.md](identity.md)'s
  (recovery keys and passkey members) and
  [ext-invite-links.md](ext-invite-links.md)'s (invite keys). An
  administrator pseudonym's keys are [peers.md](peers.md)'s.
- **Test fixtures** are built from an identity seed alone: X-Wing seed
  `SHA-256("frasil/device-hybrid-seed/v1" || identity seed)` and ML-DSA-65
  seed `SHA-256("frasil/device-mldsa-seed/v1" || identity seed)`. Only test
  vectors use these derivations. A fixture's continuity key derives from
  its identity seed as any device's does.

**The device ID.** A device's keys give two hashes:

```text
kc        = SHA-256("frasil/device-keys-commitment/v1" || field(mldsa) || field(xwing))
device ID = SHA-256("frasil/device-id/v1" || ed (32) || kc (32))
```

- `ed` is the Ed25519 identity key, `mldsa` the ML-DSA-65 key and `xwing`
  the X-Wing key. `kc` is the **keys commitment**.
- Every holder of keys that signs events has a device ID by this rule, not
  only a device: every list member ([identity.md](identity.md)), an invite
  key ([ext-invite-links.md](ext-invite-links.md)) and an administrator
  pseudonym ([peers.md](peers.md)). A holder with no X-Wing key, a recovery
  agent or an administrator pseudonym, hashes `xwing` as the empty string:
  `field(xwing)` is `u32be(0)`.
- The **identity key** is the Ed25519 key alone. It signs, and an envelope
  carries it ([events.md](events.md)), but it never names a device: two
  key holders may share an Ed25519 key and differ in `kc`, and they are two
  devices. Every format that names a device names its device ID. A
  structure that needs the Ed25519 key carries `ed || kc`, 64 bytes, from
  which anyone computes the device ID.

**Keys by their hash.** A verifier, and a device that seals to a holder,
takes the holder's ML-DSA-65 and X-Wing keys from any source, and accepts
them exactly when they hash to the holder's `kc`. Where it knows the holder
only by its device ID, it takes the Ed25519 key with them and accepts the
three exactly when they hash to that device ID. Its sources include the
structure being verified, a record of any log, valid or void, another
member's device list, an admission exchange and a cache.
No source is trusted for anything: keys that hash to the commitment are the
holder's, wherever they came from, and keys that do not are not. A
structure that carries keys as a holder's, and whose keys do not hash to
the device ID or `kc` it names, is `NotCommitted`.

- Each key still passes its check where it enters (section 3.4), before
  it is hashed or used.
- Two key sets under one `kc`, or two `(ed, kc)` under one device ID, need
  a SHA-256 collision. So a holder has one ML-DSA-65 key and one X-Wing
  key, and a verifier has one key to try.
- A verifier that holds no keys hashing to a holder's `kc` cannot check its
  ML-DSA-65 half yet (`NoHybridKey`, pending). That says nothing against
  the holder, and the check runs again when any source brings the keys.

### 2.4 The X-Wing wrap

A **wrap** seals a plaintext to one X-Wing public key:

```text
offset  length  field
0       1       version = 0x01
1       2       u16be(suite) = 0x647a
3       1,120   enc
1,123   n + 16  ciphertext

(enc, ciphertext) = HPKE-Seal(recipient's X-Wing key, info, aad = "", plaintext)
```

| Suite | HPKE KEM | State |
|---|---|---|
| X-Wing (MLKEM768-X25519) | `0x647a` | the only suite |
| Any other, DHKEM(X25519, HKDF-SHA256) `0x0020` included | | refused, `UnsupportedVersion` |

- `info` starts with the label of the wrap's use, then `u16be(suite)`, then
  what the using document binds: the log where there is one, and the
  recipient or the exchange. A wrap therefore opens under no other suite,
  use, log or recipient.
- A wrap names no recipient; a device finds its own by trial decryption.
- A wrap carries no signature of its own. A key wrap travels only inside a
  scheme-2 event whose author is its wrapper, or as the copy an invite drop
  carries, which [ext-invite-links.md](ext-invite-links.md) checks against
  that event's delivery. Every other use authenticates
  what it carries as its document says: a mailbox item's body is signed on
  its own, an exchange message is bound by the admission code, and a slot
  token's slot is named in a scheme-2 event.

Every Frasil seal to an X-Wing key uses this layout:

| Use | Label | `info` binds, after the suite | Length |
|---|---|---|---|
| Bundle wrap ([keys.md](keys.md)) | `frasil/bundle-wrap/v1` | the log, the key names, the recipient's device ID | 1,236 |
| Space wrap ([keys.md](keys.md)) | `frasil/space-wrap/v1` | the log, the key names, the grantee space and rotation | 1,236 |
| Removal wrap ([keys.md](keys.md)) | `frasil/removal-wrap/v1` | the log, the key names, the recipient's device ID | 1,236 |
| Slot token ([peers.md](peers.md)) | `frasil/skeleton-token/v1` | the space, the slot, the grantee's device ID | 1,171 |
| Exchange message ([admission.md](admission.md)) | `frasil/admission/seal/v1` | the request and the message type | at least 1,139 |
| Welcome ([admission.md](admission.md)) | `frasil/welcome/v1` | the recipient's device ID | at least 1,139 |
| Device mailbox item ([transport.md](transport.md)) | `frasil/mailbox-item/v1` | the recipient's device ID | 1,139 to 262,144 |

- **Which key.** A wrapper seals to a device's X-Wing key only when it
  hashes, with an ML-DSA-65 key, to the device's `kc`, and `ed` with that
  `kc` to the device ID it seals for (section 2.3, "Keys by their hash").
  It may take the keys from any source, a peer's listing included, since
  the hash decides. A grant key is not a device's: a wrapper takes it from
  a notice ([keys.md](keys.md)), bound by its rotation's commitment. There
  is no fallback: a holder whose keys hold no X-Wing key receives no
  wrap.

### 2.5 Signature schemes

| Code | Scheme | Used by |
|---|---|---|
| 0 | Ed25519, verified strictly | units, and structures verified once, at once |
| 1 | reserved | refused, `UnsupportedVersion` |
| 2 | Ed25519 and ML-DSA-65, both of which MUST verify | authority events and possession proofs (section 3.8) |

Every signed structure names its scheme. A deterministic CBOR map, such as
an event, carries key 9, `scheme`: absent for scheme 0, `2` for scheme 2,
and `Malformed` when it holds 0, so each structure has one encoding. A
length-prefixed statement appends `field(u8(scheme))` for a scheme other
than 0. A fixed binary layout carries a scheme byte in its header, inside
what is signed. A verifier refuses a scheme it does not know as
`UnsupportedVersion`, and never guesses.

**Scheme 0** signs `tbs`, the bytes the structure's document defines, which
begin with the structure's own label: `signature = Ed25519-Sign(seed, tbs)`.

**Scheme 2** signs the same `tbs`, with the scheme field set to 2:

```text
m_ed      = "frasil/hybrid-signature/ed25519/v1" || ed_public (32) || tbs
m_ml      = "frasil/hybrid-signature/mldsa/v1" || ed_public (32)
            || SHA-256(mldsa_public) (32) || tbs
sig_ed    = Ed25519-Sign(ed_seed, m_ed)                        64 bytes
sig_ml    = ML-DSA.Sign(mldsa_secret, m_ml, ctx = "")         3,309 bytes
signature = sig_ed || sig_ml                                  3,373 bytes
```

- **The Ed25519 half stands on its own.** `m_ed` needs only the signer's
  Ed25519 key, so a verifier checks it before it looks anything up, and only
  the holder of an Ed25519 key can make a replica wait for the keys of a
  device that has that key.
- **The ML-DSA-65 half binds both keys,** so it cannot be moved under
  another key pair. The Ed25519 half needs no hash of the ML-DSA-65 key:
  the signer is named by its device ID, and the verifier takes the
  ML-DSA-65 key whose hash is the signer's `kc` (below).
- **Each half has its own label,** so neither half's message reads as the
  other's or as a scheme-0 message. The scheme is inside `tbs`, so a
  scheme-2 signature cut to its Ed25519 half fails as scheme 0 too.
- ML-DSA's `M'` is `0x00 || 0x00 || m_ml`: an empty context, since the label
  already separates the domain.
- A signer SHOULD sign deterministically, with ML-DSA-65's `rnd` set to 32
  zero bytes, so that one structure has one signed encoding. A signer that
  must hedge against fault attacks MAY use the hedged variant. A verifier
  accepts both; an event signed twice is still one event, because its ID
  leaves out the signature ([events.md](events.md)).

**Where a verifier takes an ML-DSA-65 key.** From any source, by its hash
(section 2.3, "Keys by their hash"): the ML-DSA-65 key that, with an X-Wing
key, or with none for a holder that has none, hashes to the signer's `kc`.
The signed structure names the signer: an event by its envelope's `ed` and
`kc` ([events.md](events.md)), any other structure by the device ID or the
`ed || kc` its document gives it. An administrator slot's keys, which sign
no event, are named instead by the slot's Ed25519 key and the SHA-256 of
its ML-DSA-65 key ([peers.md](peers.md)). The source vouches for nothing,
so a key taken from a void event, from another member's list or from a
cache is as good as one taken from the signer's own grant, and no record
can attach a key of its own to a signer. A key-set statement (section 2.7)
is the signer's own record of further keys, and no verifier takes a key
it binds for a key the signer signs or receives under. A record that MUST
name an ML-DSA-65 key and does not is `Malformed`.

### 2.6 The label registry

Every label protocol 1 uses, by the document that defines its use. A label's
bytes are its ASCII; the vectors give each in hex. No label, purpose string
or reserved string equals another or is a prefix of another.

| Label | Used as | In |
|---|---|---|
| `frasil/hybrid-signature/ed25519/v1` | first bytes of the message the Ed25519 half of a scheme-2 signature signs | crypto |
| `frasil/hybrid-signature/mldsa/v1` | first bytes of the message the ML-DSA-65 half signs | crypto |
| `frasil/device-hybrid-seed/v1` | hash prefix of a test fixture's X-Wing seed | crypto |
| `frasil/device-mldsa-seed/v1` | hash prefix of a test fixture's ML-DSA-65 seed | crypto |
| `frasil/device-keys-commitment/v1` | hash prefix of a keys commitment, `kc` | crypto |
| `frasil/device-id/v1` | hash prefix of a device ID | crypto |
| `frasil/continuity-key/v1` | HKDF info of a device's continuity key | crypto |
| `frasil/key-set/v1` | first bytes of what a key-set statement's signature signs | crypto |
| `frasil/key-set-id/v1` | hash prefix of a key-set statement's ID | crypto |
| `frasil/event/v1` | first bytes of what an event signs | [events](events.md) |
| `frasil/event-id/v1` | hash prefix of an event ID | [events](events.md) |
| `frasil/device-list/possession/v3` | first bytes of the possession statement | [identity](identity.md) |
| `frasil/device-list/seniority/v1` | hash prefix that orders list members for the seniority pick | [identity](identity.md) |
| `frasil/account-link/v1` | first bytes of an account link statement | [identity](identity.md) |
| `frasil/account-unlink/v1` | first bytes of an account unlink statement | [identity](identity.md) |
| `frasil/key-fingerprint/v1` | first bytes of a fingerprint's digest input | [identity](identity.md) |
| `frasil/recovery/v1` | HKDF salt of every recovery-key derivation | [identity](identity.md) |
| `frasil/recovery-key/hybrid/v1` | HKDF info of a recovery key's X-Wing seed | [identity](identity.md) |
| `frasil/recovery-key/mldsa/v1` | HKDF info of a recovery key's ML-DSA-65 seed | [identity](identity.md) |
| `frasil/recovery-key/fetch/v1` | HKDF info of a recovery key's fetch seed | [identity](identity.md) |
| `frasil/passkey-prf-input/v2` | the bytes SHA-256 hashes into the passkey PRF input | [identity](identity.md) |
| `frasil/passkey-extract/v1` | HKDF salt of the passkey extract | [identity](identity.md) |
| `frasil/passkey-member/v1` | first bytes of the HKDF info of a passkey member's Ed25519 seed | [identity](identity.md) |
| `frasil/passkey-unlock/v1` | first bytes of the HKDF info of a passkey's unlock key | [identity](identity.md) |
| `frasil/passkey/hybrid/v1` | first bytes of the HKDF info of a passkey member's X-Wing seed | [identity](identity.md) |
| `frasil/passkey/mldsa/v1` | first bytes of the HKDF info of a passkey member's ML-DSA-65 seed | [identity](identity.md) |
| `frasil/passkey/fetch/v1` | first bytes of the HKDF info of a passkey member's fetch seed | [identity](identity.md) |
| `frasil/passkey/continuity/v1` | first bytes of the HKDF info of a passkey member's continuity key | [identity](identity.md) |
| `frasil/roster/seniority/v1` | hash prefix that orders grants by seniority | [roster](roster.md) |
| `frasil/checkpoint-record/v1` | hash prefix of a checkpoint record's digest | [roster](roster.md) |
| `frasil/merge-key/v1` | info prefix of a merged content key | [keys](keys.md) |
| `frasil/merge-upload/v1` | info prefix of a merged upload seed | [keys](keys.md) |
| `frasil/merge-grant/v1` | info prefix of a merged grant seed | [keys](keys.md) |
| `frasil/grant-key/v1` | HKDF info of a grant key's X-Wing seed | [keys](keys.md) |
| `frasil/grant-commitment/v1` | hash prefix of a grant rotation's commitment | [keys](keys.md) |
| `frasil/read-credential/v1` | HKDF info of a read credential's seed | [keys](keys.md) |
| `frasil/upload-key/v1` | HKDF info of an upload key's seed | [keys](keys.md) |
| `frasil/space-metadata-key/v1` | HKDF info of a state's metadata key | [keys](keys.md) |
| `frasil/object-id-key/v1` | HKDF info of a state's object ID key | [keys](keys.md) |
| `frasil/object-nonce-key/v1` | HKDF info of a state's object nonce key | [keys](keys.md) |
| `frasil/key-link/v1` | info prefix of a link key, and associated-data prefix of a link | [keys](keys.md) |
| `frasil/bundle-wrap/v1` | HPKE info prefix of a bundle wrap | [keys](keys.md) |
| `frasil/space-wrap/v1` | HPKE info prefix of a space wrap | [keys](keys.md) |
| `frasil/removal-wrap/v1` | HPKE info prefix of a removal wrap | [keys](keys.md) |
| `frasil/space-event/v1` | info prefix of a body key, and associated-data prefix of a space event's sealed part | [keys](keys.md) |
| `frasil/space-event-commitment/v1` | HKDF info of a body key's commitment | [keys](keys.md) |
| `frasil/rotation-rank/v1` | hash prefix of a device's rank for a trigger | [keys](keys.md) |
| `frasil/name/v1` | associated-data prefix of a sealed name | [keys](keys.md) |
| `frasil/unit/v1` | info prefix of a unit's body key, and associated-data prefix of its seal | [units](units.md) |
| `frasil/unit-key/v1` | HKDF info of a state's unit key | [units](units.md) |
| `frasil/unit-commitment/v1` | HKDF info of a unit's body key commitment | [units](units.md) |
| `frasil/object-seal-key/v1` | HKDF info of a state's object seal key | [units](units.md) |
| `frasil/object-chunk/v1` | associated-data prefix of an object's chunk | [units](units.md) |
| `frasil/stream-id/v1` | hash prefix of a stream ID | [units](units.md) |
| `frasil/head-statement/v1` | first bytes of what a head statement signs | [units](units.md) |
| `frasil/space-snapshot/v1` | first bytes of what a space snapshot signs | [units](units.md) |
| `frasil/member-key/v1` | HKDF info of a state's member key | [transport](transport.md) |
| `frasil/member-offer/v1` | prefix of an offer tag's HMAC input | [transport](transport.md) |
| `frasil/member-transcript/v1` | prefix of an attach's transcript hash | [transport](transport.md) |
| `frasil/member-answer/v1` | prefix of an answer's proof | [transport](transport.md) |
| `frasil/member-identify/v1` | prefix of what a device signs to bind itself to a connection | [transport](transport.md) |
| `frasil/peer-binding/v1` | prefix of the device-to-peer binding hash | [transport](transport.md) |
| `frasil/server-channel/v1` | prefix of the server binding's channel value | [transport](transport.md) |
| `frasil/lan-key/v1` | HKDF info of a state's local-network announcement key | [transport](transport.md) |
| `frasil/lan-announce/v1` | associated data of a member announcement | [transport](transport.md) |
| `frasil/mailbox/v1` | prefix of a mailbox address hash | [transport](transport.md) |
| `frasil/mailbox-collect/v1` | prefix of what a device signs to collect its own mailbox | [transport](transport.md) |
| `frasil/mailbox-item/v1` | HPKE info prefix of a sealed device mailbox item | [transport](transport.md) |
| `frasil/p1/member` | ALPN of a member connection | [transport](transport.md) |
| `frasil/p1/peer` | ALPN of a device-to-peer connection | [transport](transport.md) |
| `frasil/p1/nearby` | ALPN of a nearby pairing connection | [transport](transport.md) |
| `frasil/storage-proof/v1` | first bytes of a credential proof's statement | [peers](peers.md) |
| `frasil/storage-merge/v1` | first bytes of a merge statement's message | [peers](peers.md) |
| `frasil/skeleton-twin/v1` | HKDF info of a twin secret | [peers](peers.md) |
| `frasil/skeleton-twin-commitment/v1` | hash prefix of a twin commitment | [peers](peers.md) |
| `frasil/skeleton-binding/v1` | HKDF info of a binding key, and associated-data prefix of a binding | [peers](peers.md) |
| `frasil/skeleton-device/v1` | first bytes of the statement a device signs over its pseudonym | [peers](peers.md) |
| `frasil/skeleton-token/v1` | HPKE info prefix of a slot token's seal | [peers](peers.md) |
| `frasil/skeleton-slot/ed25519/v1` | HKDF info of an administrator slot's Ed25519 seed | [peers](peers.md) |
| `frasil/skeleton-slot/mldsa/v1` | HKDF info of an administrator slot's ML-DSA-65 seed | [peers](peers.md) |
| `frasil/skeleton-enrol/v1` | first bytes of the statement a slot's keys sign to enrol a pseudonym | [peers](peers.md) |
| `frasil/skeleton-root/v1` | first bytes of the statement the founder's device signs over its pseudonym | [peers](peers.md) |
| `frasil/skeleton/seniority/v1` | hash prefix of an administrator slot's seniority | [peers](peers.md) |
| `frasil/admission/commit/v1` | prefix of the joiner's commitment | [admission](admission.md) |
| `frasil/admission/code/v1` | prefix of the code hash | [admission](admission.md) |
| `frasil/admission/heads/v1` | prefix of a heads hash | [admission](admission.md) |
| `frasil/admission/seal/v1` | HPKE info prefix of an exchange message | [admission](admission.md) |
| `frasil/admission/setup/v1` | prefix of the setup MAC's input | [admission](admission.md) |
| `frasil/admission/setup-tag/v1` | prefix of the setup tag | [admission](admission.md) |
| `frasil/admission/prompt/v1` | prefix of what a lookup prompt's signature signs | [admission](admission.md) |
| `frasil/welcome/v1` | HPKE info prefix of a sealed welcome | [admission](admission.md) |
| `frasil/access-request/v1` | prefix of what an access request's signature signs | [admission](admission.md) |
| `frasil/welcome-request/v1` | prefix of what a welcome request's signature signs | [admission](admission.md) |
| `frasil/sealed-device-keys/v1` | associated-data prefix of sealed device keys, and HKDF info of a kind 2 sealing key | [at-rest](at-rest.md) |
| `frasil/unlock-key/v1` | HKDF salt of a kind 2 sealing key | [at-rest](at-rest.md) |
| `frasil/at-rest/seal-key/v1` | HKDF info of a seal key | [at-rest](at-rest.md) |
| `frasil/at-rest/tag-key/v1` | HKDF info of a tag key | [at-rest](at-rest.md) |
| `frasil/at-rest/scope/v1` | prefix of a scope tag's HMAC input | [at-rest](at-rest.md) |
| `frasil/at-rest/item/v1` | prefix of an item tag's HMAC input | [at-rest](at-rest.md) |
| `frasil/at-rest/record/v1` | associated-data prefix of a record | [at-rest](at-rest.md) |
| `frasil/at-rest/mark/v1` | associated-data prefix of the continuity mark | [at-rest](at-rest.md) |
| `frasil/at-rest/app-key/v1` | HKDF info prefix of an application key | [at-rest](at-rest.md) |
| `frasil/space-file/key/v1` | HKDF info of a space file's sealing key | [ext-space-files](ext-space-files.md) |
| `frasil/space-file/way-in/v1` | associated-data prefix of a sealed way in | [ext-space-files](ext-space-files.md) |
| `frasil/invite/v1` | HKDF salt of every invite-key derivation | [ext-invite-links](ext-invite-links.md) |
| `frasil/invite/hybrid/v1` | HKDF info of an invite key's X-Wing seed | [ext-invite-links](ext-invite-links.md) |
| `frasil/invite/mldsa/v1` | HKDF info of an invite key's ML-DSA-65 seed | [ext-invite-links](ext-invite-links.md) |
| `frasil/invite/locator/v1` | HKDF info of an invite drop's locator | [ext-invite-links](ext-invite-links.md) |
| `frasil/invite/drop/v1` | HKDF info of an invite drop's key, and its associated-data prefix | [ext-invite-links](ext-invite-links.md) |
| `frasil/leave-request/v1` | prefix of what a leave request's signature signs | [admission](admission.md) |
| `frasil/leave-done/v1` | prefix of what a leave acknowledgement's signature signs | [admission](admission.md) |
| `frasil/welcome-declined/v1` | prefix of what a decline notice's signature signs | [admission](admission.md) |
| `frasil/restricted-key/v1` | HKDF info prefix of a restricted space's content key | [ext-restricted-spaces](ext-restricted-spaces.md) |
| `frasil/parent-reference/v1` | HKDF info of the key that seals a restricted unit's parent state, and that seal's associated-data prefix | [ext-restricted-spaces](ext-restricted-spaces.md) |
| `frasil/ephemeral-key/v1` | HKDF info of the ephemeral key | [ext-ephemeral](ext-ephemeral.md) |
| `frasil/ephemeral/v1` | prefix of what a sender signs, and of the seal's associated data | [ext-ephemeral](ext-ephemeral.md) |
| `frasil/ephemeral-slot/v1` | prefix of an ephemeral slot handle's HMAC input | [ext-ephemeral](ext-ephemeral.md) |
| `frasil/library-ticket/v1` | first bytes of what a ticket's issuer signs | [ext-libraries](ext-libraries.md) |
| `frasil/object-access/v1` | HKDF info of an object's access seed | [ext-libraries](ext-libraries.md) |
| `frasil/object-hold/v1` | first bytes of what a hold's proof signs | [ext-libraries](ext-libraries.md) |
| `frasil/device-signed-request/v1` | first bytes of a device-signed request's statement | [ext-app-requests](ext-app-requests.md) |
| `frasil/deposit-key/v1` | `DeriveKeyPair` info of a peer's deposit key, and hash prefix of its key ID | [ext-deposit-tokens](ext-deposit-tokens.md) |
| `frasil/deposit-token/v1` | first bytes of a deposit token's VOPRF input | [ext-deposit-tokens](ext-deposit-tokens.md) |
| `frasil/loro-peer/v1` | hash prefix of a writer's Loro peer ID | [adapter-loro](adapter-loro.md) |

**Purpose strings.** `"ed25519"` is the whole HKDF info of a recovery key's
Ed25519 seed under the salt `frasil/recovery/v1`, and of an invite key's
under `frasil/invite/v1`. Inside the passkey infos, `"ed25519"` and
`"device-keys"` are length-prefixed fields after the label. Neither is used
as a label on its own. `"x25519"` is reserved as a purpose string.

**Reserved.** These strings MUST NOT be used as labels, and no new label may
equal or be a prefix of one: `frasil/admission/keys/v1`, `frasil/aead/v1`,
`frasil/blob-id/v1`, `frasil/blob-nonce/v1`, `frasil/blob-part/v1`
followed by one zero byte, `frasil/blob/v1/chunk`,
`frasil/blob/v1/manifest`, `frasil/comparison-code/commit/v1`,
`frasil/comparison-code/v1`, `frasil/device-keys/v1`,
`frasil/device-list/entry/v1`, `frasil/device-list/label/v1`,
`frasil/device-list/possession/v1`, `frasil/device-list/possession/v2`,
`frasil/device-list/v1`, `frasil/device-proof/v1`, `frasil/invite-pending/v1`,
`frasil/invite-wrap-signature/v1`, `frasil/invite-wrap/v1`,
`frasil/key-chain-signature/v1`, `frasil/key-chain/v1`,
`frasil/key-registration/v1`, `frasil/lan/v1`, `frasil/member/1`,
`frasil/member/v1`, `frasil/metadata-key/v1`, `frasil/nearby/1`,
`frasil/passkey-prf-input/v1`, `frasil/peer/1`, `frasil/presence/v1`,
`frasil/proposal/v2`, `frasil/scope-blob-id/v1`,
`frasil/scope-blob-nonce/v1`, `frasil/scope-key/v1`,
`frasil/scope-metadata-key/v1`, `frasil/scope-wrap/v1`,
`frasil/scoped-aead/v1`, `frasil/sealed-invite/v1`,
`frasil/sealed-pending-update/v1`, `frasil/snapshot/v1`, `frasil/update/v1`,
`frasil/vault-roster/entry/v1`, `frasil/vault-roster/label/v1`,
`frasil/vault-roster/v1`, `frasil/wrap-signature/v1` and `frasil/wrap/v1`.

**Other names Frasil keeps,** which feed no primitive: capability names
that begin `frasil.` ([roster.md](roster.md)); ephemeral names and mailbox
content names that begin `frasil/` ([ext-ephemeral.md](ext-ephemeral.md),
[transport.md](transport.md)); the WebSocket subprotocol `frasil.p1`
([transport.md](transport.md)); the QR prefixes `FRASIL-FP1:`
([identity.md](identity.md)), `FRASIL-ADMIT:` and `FRASIL-SETUP:`
([admission.md](admission.md)); and the nearby name `setup-<tag>` of a
headless device in setup mode ([admission.md](admission.md),
[transport.md](transport.md)).

### 2.7 Key sets

A device's **key set** is the keys it vouches for, each named by its
algorithm and the hash of its public key. The three keys its device ID
commits to are always in it, and they never change (section 2.3). A
**key-set statement** binds further keys to the unchanged device ID; the
device signs it with the keys its device ID commits to.

**Algorithm codes.**

| Code | Algorithm | Role | Public key |
|---|---|---|---|
| 0 | never assigned | | `Malformed` |
| 1 | Ed25519 | signing | 32 bytes |
| 2 | ML-DSA-65 | signing | 1,952 bytes |
| 3 | X-Wing | wrapping | 1,216 bytes |
| 4 | SLH-DSA-SHA2-192s | continuity | 48 bytes |
| 5 to 65,535 | unassigned | carried and hashed, never used | |

- An **entry** is `[code, state, SHA-256(public key)]`, with state 0,
  **bound**, or 1, **retired**. It names a key by the SHA-256 of its public
  key, as scheme 2's `m_ml` names an ML-DSA-65 key (section 2.5).
- A code a verifier does not know is carried: its entry stays in the
  statement, the statement's ID hashes it, and nothing verifies, wraps or
  signs under the key it names.
- A key whose role is **continuity** serves only to authorise a change of
  its device's algorithms. Protocol 1 defines no such change, so no
  structure is signed under a continuity key and no verifier verifies
  under one. A device signs once under its own, to check its derivation
  (below), and the signature never leaves it.

**The continuity key.** A device's continuity key derives from its
identity seed:

```text
c        = HKDF-Expand(HKDF-Extract(none, identity seed), "frasil/continuity-key/v1", 72)
SK.seed  = c[0..24]
SK.prf   = c[24..48]
PK.seed  = c[48..72]
(SK, PK) = slh_keygen_internal(SK.seed, SK.prf, PK.seed)       FIPS 205, Algorithm 18
continuity key = PK = PK.seed || PK.root                       48 bytes
```

- The components are taken in the order in which FIPS 205's `slh_keygen`
  (Algorithm 21) draws them, and passed to Algorithm 18 as they are.
- It is the one key a device derives from another of its secrets (section
  2.3). Every device has one, whatever made its seeds, and nothing is
  sealed or stored for it ([at-rest.md](at-rest.md), "Sealed device keys").
  A quantum adversary that breaks Ed25519 learns the identity key's secret
  scalar, which is a hash of the identity seed, and not the seed, so it
  learns nothing of the continuity key.
- A passkey member derives its continuity key from its PRF output
  ([identity.md](identity.md), "Passkey members"), and a test fixture as a
  device does (section 2.3). No other holder of keys has one, since none
  writes in spaces as a device does, for as long as a device lasts: a recovery
  key writes in no space, and a new sheet replaces it
  ([identity.md](identity.md), "Kinds of list member" and "Rotating a
  passkey and replacing a recovery key"); a recovery agent writes in no
  space; an invite key signs one successor and is then out
  ([ext-invite-links.md](ext-invite-links.md)); an administrator pseudonym
  signs the skeleton events of its slot, storage events of one space, has
  no X-Wing key for an entry of code 3 to name, and serves only until
  a new enrolment replaces it with a fresh one ([peers.md](peers.md),
  "Enrolment").
- **Checking the derivation.** Before a device first writes a statement, it
  derives its continuity key pair, signs the empty message with
  `slh_sign_internal` (FIPS 205, Algorithm 19), deterministic, with no
  `addrnd`, and verifies the signature with `slh_verify_internal` (Algorithm
  20) under the public key whose SHA-256 its entry of code 4 holds. A device
  whose signature does not verify writes no statement, and its client
  reports `BadDerivation` (section 2.8) to its application. No statement
  ever moves a pinned continuity key (section 3.12), and nothing in
  protocol 1 checks that a bound continuity key is one its device can sign
  with, so a wrong derivation that reached a pin would stay there. A
  passkey member checks its own the same way.
- **Known answers.** Before it writes any statement, an implementation MUST
  match the whole of crypto.json's `continuity_keys` (section 5): NIST's
  ACVP key-generation, deterministic signing and verification answers for
  SLH-DSA-SHA2-192s; the empty message signed and verified under fixed
  components; and an independent computation of each step of both
  derivations, from an identity seed and from a passkey member's PRF output
  ([identity.md](identity.md), "Passkey members"): `prk`, the 72 bytes, the
  three components, `PK`, the hash in entry 4, and the SHA-256 of the
  signature of the empty message that checks the derivation. `PK` does not
  depend on `SK.prf`, which only signing reads, so that last hash is the
  one answer that shows `SK.prf` derived as this section says.

**The statement.**

```text
statement = CBOR {0: 1,                  version
                  1: device ID (32),
                  2: seq,                unsigned, from 1
                  3: prev (32),          the ID of the device's statement at seq − 1;
                                         absent when seq is 1
                  4: entries}            1 to 16 entries, strictly ascending by code

entry        = CBOR [code (unsigned, 1 to 65,535), state (unsigned, 0 or 1),
                     SHA-256(public key) (32)]
statement ID = SHA-256("frasil/key-set-id/v1" || statement)
tbs          = "frasil/key-set/v1" || field(statement) || field(u8(2))
signed       = CBOR {1: statement (bytes),
                     2: the device's scheme-2 signature of tbs (3,373)}
```

- `statement` and `signed` are deterministic CBOR maps
  ([overview.md](overview.md), "Deterministic CBOR"). A statement is signed
  under scheme 2 only, and `tbs` ends with the scheme, as every
  length-prefixed statement's does (section 2.5).
- The entries are the device's whole key set as of the statement. Entries
  1, 2 and 3, bound, name the keys its device ID commits to: its Ed25519,
  ML-DSA-65 and X-Wing keys. Entry 4, bound, names its continuity key.
  Every statement has these four, so each known code appears once. Any
  other entry binds or retires a key under a code this protocol leaves
  unassigned; a protocol 1 device writes none.
- A code from 5 up is the only extension that version 1 carries. A state
  other than 0 or 1, an entry of other than three elements, or a map key
  above 4 is `Malformed` (section 3.11), so any other change to the format
  needs a statement of version 2, which a replica that knows only version 1
  finds `UnsupportedVersion` and does not pin.
- `seq` numbers a device's statements and `prev` links each to the one
  before. They are the statement's own, apart from the `seq` and `prev` of
  the units that carry it. A device signs at most one statement at a
  `seq`, and the next one only when its key set changes. In protocol 1 a
  device's key set does not change, so a device signs one statement, at
  `seq` 1. `seq` and `prev` are there so that a replica that pins
  statements follows a device's later ones in order once codes from 5 up
  are assigned and a device's key set can change.
- A protocol 1 statement is a function of the device's keys alone: it holds
  no time and no random draw. A statement's ID leaves out the signature, so
  a statement signed again, by the device or by the same device restored
  from a backup, is the identical statement, whatever randomness its
  signature drew (section 2.5). So an honest device never causes
  `KeySetConflict` (section 3.12).
- A statement at `seq` 1 is 190 bytes, and signs to 3,571; with `prev`, at
  a `seq` below 24, 225 and 3,606. The largest, of 16 entries, is 701
  bytes and signs to 4,083.

**The statement unit.** A unit of the system stream of type
`frasil:key-set` carries a statement ([units.md](units.md), "Frasil's own
units"): its content is `signed`, and its writer is the statement's
device.

- It is a unit as any other: sealed under the space's current state,
  signed under scheme 0 until the classical sunset as every unit is
  (section 3.8), judged by the write rule, and stored, forwarded, served
  and counted as any unit of the system stream ([units.md](units.md);
  [peers.md](peers.md)). Whatever its content holds, it decides no verdict
  of itself or of any other event. A replica that does not implement key
  sets holds it as any valid unit of a system type it does not know: the
  unit stays valid and its content is refused (`WrongStream`,
  [units.md](units.md), "Adapter types"). The statement inside carries its
  own scheme-2 signature, which is what a verifier checks (section 3.11).
- One with a statement at `seq` 1, at its writer's `seq` from 2 to 23,
  with one parent and no cuts, no `stream_prev` and no padding, sealed
  under a state of one rotation, is 3,982 bytes signed under scheme 0, or
  7,294 under scheme 2, against the 1,048,576 bytes a unit may hold
  ([units.md](units.md), "Limits"). The largest statement, 4,083 bytes
  signed, fits under either scheme with every parent and cut an envelope
  may name.
- **When it is written.** A device writes its statement in a space only
  together with its next unit there, in the same commit and just before
  it, never as a unit on its own account. It writes none before an event
  that is not a unit: not before a roster event, a key event, a checkpoint,
  a device-list event, an anchor or a storage event. Nor does it write one
  before a list copy, a unit of type `frasil:list`, which carries
  device-list events and may be what makes the device a member as of the
  unit after it ([units.md](units.md), 2.12): the statement goes with the
  first unit after the copies. So a device whose first write in a space
  admits a member, rotates its keys or votes for a checkpoint writes its
  statement there only with its first unit after that.
- **Its place in the chain.** The statement unit takes the `seq`, `prev`,
  parents and cuts that the device's next unit would take, and that unit
  follows it at the next `seq`: its `prev` is the statement unit, and its
  cuts are the statement unit's. Its parents are the statement unit's
  parents and the statement unit, less the old `prev` when that is not a
  space event. Every space event the statement unit cites stays among
  them ([units.md](units.md), 3.4 What a writer does, item 3), the old
  `prev` included when it is one, as for a founder's or an
  administrator's first unit after its own space events. One space event
  does not stay: an old `prev` that is neither the checkpoint the device
  follows nor after it ([roster.md](roster.md), 3.15.7, "Following"). The
  statement unit cites it as its `prev`, which may be any event; as a
  parent of the next unit it would make that unit `MixedCut`
  ([roster.md](roster.md), 3.15.1), and the checkpoint, a later space
  event, is in the statement unit's past. When that makes
  257 parents, the next unit leaves out the lowest of them, by height and
  then by ID, that is not a space event, so that it names at most 256
  ([events.md](events.md), "Limits"); the statement unit cites that
  parent. Only when all 256 of the statement unit's parents are space
  events does the lowest of those leave instead: the statement unit cites
  it, and the write goes on.
- **How often.** A device writes a given statement in a space once while
  it holds the space. It writes it with its next unit there only when it
  has not written a statement of that `seq` or above there before, and it
  keeps, per space, the `seq` of the last statement it wrote there
  ([at-rest.md](at-rest.md), table `key_set_written`), so that neither a
  checkpoint, nor an admission, nor forgetting the past before a
  checkpoint, nor a restart makes it write the same statement there
  again. A space it keeps in memory only ([at-rest.md](at-rest.md), 3.7 A
  memory-only log) has no such record: there it reads the statement units
  of its own that the space holds. A device that forgets a space, or drops
  it for its own erasure, forgets that record with the space's others
  ([at-rest.md](at-rest.md), 3.4); if it holds the space again, its
  presence there is new, and it writes its statement there once more with
  its next unit, whatever of its earlier chain comes back. It does not
  re-submit a statement unit that the checkpoint in effect makes late or
  that is refused ([units.md](units.md), 3.11, "Re-submission"): a
  replica reads the statement whatever the unit's verdict (section 3.11).
  A device that writes no unit in a space, such as a member at `read`,
  writes no statement there.
  So a statement enters a space with a device's first unit there, and in
  protocol 1, where a device signs one statement (above), again only
  after the device has forgotten the space and holds it once more. A
  statement unit costs the space 3,982 bytes per writing device under
  scheme 0, or 7,294 under scheme 2, counted against its quota as any
  unit is ([peers.md](peers.md), "Quotas and rates").
- A verifier learns a device's statement from the statement units it opens
  in the spaces they share in which the device writes units (section
  3.11; section 4, "Who no one pins").
- A person's device list carries no statement: its copies carry
  device-list events only ([units.md](units.md), "Frasil's own units"), and
  a replica drops from a copy each event that fails as a device-list
  event, so a list event that named such an event as its `prev` could not
  be placed.

**What a bound key may do.** In protocol 1, nothing. A key that a statement
binds and the device ID does not commit to is never verified under,
wrapped to, or taken from the statement as a key of the device's, and a
retired entry changes nothing. A statement records, verifiably and early,
which further keys a device vouched for while the keys its device ID
commits to were sound. A replica that verifies a device's statements pins
them in order of `seq` (section 3.12).

### 2.8 Error classes

Besides those of [overview.md](overview.md), "Error classes":

| Class | Meaning | Sort |
|---|---|---|
| `BadDerivation` | a device's or passkey member's check of its own continuity key's derivation fails: its signature of the empty message does not verify under `PK` (section 2.7); it writes no key-set statement | report |
| `KeySetConflict` | a valid key-set statement that contradicts the device's pin: one at any `seq` that binds another continuity key; another at the pin's `seq`; one at the `seq` before whose ID is not the pin's `prev`; or one at the `seq` after whose `prev` is not the pin | report |

## 3. Procedures

Constants, from RFC 8032 and RFC 7748: `p = 2^255 − 19`;
`d = −121665/121666 mod p` =
`37095705934669439343138083508754565189542113879843219016388785533085940283555`;
`ℓ = 2^252 + 27742317777372353535851937790883648493`, the order of the
Ed25519 base point `B` and of the X25519 base point `u = 9`; `O`, the
neutral element, `(0, 1)` on Edwards25519 and the point at infinity on
Curve25519. Field elements are little-endian, as both RFCs encode them.

### 3.1 Ed25519 public keys

```text
ed25519_valid(k), in order:
  1. len(k) = 32.                                               else InvalidKey
  2. Decode k as RFC 8032, section 5.1.3, says, exactly:
       y = k as a little-endian integer with bit 255 cleared; x0 = bit 255.
       y < p.
       u = y^2 − 1, v = d·y^2 + 1 (mod p); x = u·v^3·(u·v^7)^((p−5)/8).
       If v·x^2 = u, keep x; else if v·x^2 = −u, x = x·2^((p−1)/4);
       else fail.
       Not (x = 0 and x0 = 1).
       If x mod 2 ≠ x0: x = p − x.                              else InvalidKey
  3. Re-encoding (x, y) as RFC 8032, section 5.1.2, gives k.    else InvalidKey
  4. [8]P ≠ O: P is not of small order.                         else InvalidKey
  5. [ℓ]P = O: P is torsion-free.                               else InvalidKey
```

- Step 2 refuses `y ≥ p` and `x = 0` with the sign bit set, which some
  decoders accept. Step 3 then always holds; it is stated so that an
  implementation on a lenient decoder still refuses such keys.
- Step 4 refuses the eight points of order 1, 2, 4 and 8, `O` among them.
  Step 5 refuses every point with a torsion component.
- Every honest key is `[s]B` and passes.

### 3.2 X25519 public keys

An X25519 key appears only as the last 32 bytes of an X-Wing key, which
section 3.3 checks with this function.

```text
x25519_valid(k), in order:
  1. len(k) = 32.                                               else InvalidKey
  2. Bit 255 of k is 0.                                         else InvalidKey
  3. u = k as a little-endian integer; u < p.                   else InvalidKey
  4. u ≠ 0, and [ℓ]P = O for the point P with u-coordinate u,
     computed with RFC 7748's Montgomery ladder in projective
     coordinates: the result's Z is 0.                          else InvalidKey
```

- Steps 2 and 3 give one byte string per u-coordinate. The X25519 function
  is unchanged; such a key is refused before the function is given it,
  because Frasil compares keys by their bytes.
- Step 4 accepts exactly the points of order `ℓ`. It refuses the five
  small-order u-coordinates (0, 1, `p − 1` and the two points of order 8),
  every point on the twist, and every point with a torsion component. `u = 0`
  is refused explicitly because the ladder degenerates for it.
- Every honest key is `X25519(s, 9)` for a clamped `s`, and passes.

**At use.** An implementation that computes an X25519 shared secret outside
X-Wing MUST refuse an all-zero result:

```text
x25519_at_use(secret, public), in order:
  1. K = X25519(secret, public), exactly as RFC 7748, section 5.
  2. K is not 32 zero bytes.                                    else Decrypt
```

No protocol 1 format computes one; the rule binds any extension that does.
The X25519 half of an X-Wing ciphertext gets no such check: X-Wing's
combiner takes it with the ML-KEM-768 secret, and a sender that makes it
degenerate already knows the plaintext.

### 3.3 X-Wing and ML-DSA-65 public keys

```text
xwing_valid(k), in order:
  1. len(k) = 1,216.                                            else InvalidKey
  2. Each 12-bit coefficient of k[0..1152] is below 3,329
     (FIPS 203, section 7.2).                                   else InvalidKey
  3. x25519_valid(k[1184..1216]).                               else InvalidKey

mldsa_valid(k):
  1. len(k) = 1,952.                                            else Malformed
```

Every 1,952-byte string decodes as an ML-DSA-65 public key (FIPS 204,
Algorithm 23, has no failure case), so the length is the whole check. It
runs with the shape checks of the structure that names the key, so a wrong
length is `Malformed`, before any key is validated.

`verify` (section 3.7) takes the ML-DSA-65 key only with an X-Wing key, or
none for a holder that has none, that hash to the signer's `kc`, each
having passed its checks where it entered. A key that does not hash to the
`kc`, whatever its length, is never tried: step 5 fails with
`NoHybridKey` until keys that do are held.

### 3.4 Where keys are checked

A key is checked where it enters. A structure that names a refused key is
invalid for every verifier. A key is not checked again when it is used or
when it signs, and a key that fails is never canonicalised into one that
passes.

| Where | Keys | When |
|---|---|---|
| An event's `ed` ([events.md](events.md)) | Ed25519 | before the signature |
| A device-list `add` ([identity.md](identity.md)) | Ed25519, X-Wing; ML-DSA-65 | before its device ID and its possession proof |
| A recovery entry's fetch key ([identity.md](identity.md), [peers.md](peers.md)) | Ed25519 | when the entry is read, and before a peer registers it |
| A roster grant of a device, and a succeed that names one ([roster.md](roster.md)) | Ed25519, X-Wing; ML-DSA-65 | before the keys are hashed to the member's device ID |
| An invite key's grant ([ext-invite-links.md](ext-invite-links.md)) | as a device grant | as a device grant |
| A rotation's read credential and upload key ([keys.md](keys.md)) | Ed25519 | before the event is accepted |
| A notice's grant key ([keys.md](keys.md)) | X-Wing | when the sealed part opens, before anything is sealed to it |
| A newcomer's keys in admission ([admission.md](admission.md)) | Ed25519, X-Wing; ML-DSA-65 | on receipt, before any code or fingerprint is shown |
| Keys a verifier or a wrapper takes by their hash from any other source (section 2.3) | as their kind requires | before they are hashed |
| Admission's ephemeral keys ([admission.md](admission.md)) | X-Wing | on receipt, before anything is sealed to them |
| An account link's signer ([identity.md](identity.md)) | Ed25519 | before its signature |
| Any other structure's `ed`, beside its `kc` ([units.md](units.md), [transport.md](transport.md), the extensions) | Ed25519 | before its signature |
| Pseudonym, slot and credential keys a peer takes from events ([peers.md](peers.md)) | Ed25519; ML-DSA-65 | before the peer stores or acts on them |
| A handshake's endpoint keys and an `Identify`'s `ed` ([transport.md](transport.md)) | Ed25519 | before the key is stored or its signature checked |
| An ephemeral message's sender ([ext-ephemeral.md](ext-ephemeral.md)) | Ed25519 | before its signature |
| A key the client takes from its caller | as its kind requires | on entry |

### 3.5 Opening a wrap

```text
open_wrap(wrap, seed, info), in order:
  1. len(wrap) >= 1.                                            else Malformed
  2. wrap[0] = 0x01.                                            else UnsupportedVersion
  3. len(wrap) >= 3.                                            else Malformed
  4. u16be(wrap[1..3]) = 0x647a.                                else UnsupportedVersion
  5. len(wrap) is the length, or in the range, the using
     document fixes (section 2.4).                              else Malformed
  6. HPKE-Open(seed, wrap[3..1123], info, "", wrap[1123..]).    else Decrypt
```

A wrap meant for another recipient, log or use fails at step 6 as
`Decrypt`, like a damaged one. The using document then checks the plaintext.

### 3.6 Strict Ed25519 verification

A signature `sig` of message `M` under public key `A` is valid only if, in
order:

1. `len(sig) = 64`. `R` is `sig[0..32]`; `S` is `sig[32..64]` as a
   little-endian integer.
2. `S < ℓ`.
3. `R` decodes as section 3.1, step 2, and re-encodes to the same 32 bytes.
4. Neither `R` nor `A` is of small order.
5. With `k = SHA-512(R || A || M)` as a little-endian integer mod `ℓ`,
   `[S]B − [k]A`, encoded, equals `R`: the equation without the cofactor.

Any failure is `BadSignature`, or the class a structure's document names for
its proofs (`BadPossession`). `A` has passed section 3.1 already.

### 3.7 Verifying a signature

```text
verify(kind, scheme, ed, kc, tbs, signature, keys, sunset, covered),
in order:
  1. scheme is 0 or 2.                                          else UnsupportedVersion
  2. scheme is one the kind may carry (section 3.8).            else SchemeNotAllowed
  3. len(signature) = 64 for scheme 0, 3,373 for scheme 2.      else Malformed
  4. Scheme 0: section 3.6 over tbs.
     Scheme 2: section 3.6 over m_ed with signature[0..64].     else BadSignature
  5. Scheme 2: among keys, the verifier holds an ML-DSA-65 key
     mldsa_public that, with an X-Wing key or none, hashes to
     kc (section 2.3).                                          else NoHybridKey
  6. Scheme 2: ML-DSA.Verify(mldsa_public, m_ml,
     signature[64..3373], "").                                  else BadSignature
  7. After the sunset, scheme 0: the event is covered.          else Uncovered
```

- For an event, `tbs` is `"frasil/event/v1" || event` and the scheme is the
  map's key 9, and `ed` and `kc` are its keys 3 and 10.
  [events.md](events.md) runs steps 1 to 4 with its envelope checks, and
  steps 5 and 6 once the replica holds keys that hash to `kc`.
- Steps 1 to 4 need only the structure, so a peer can run them on all it
  stores, and a forgery by anyone without the author's Ed25519 key is
  refused before anything waits.
- Steps 5 and 7 are pending. Against a quantum adversary step 4 filters
  nothing; [roster.md](roster.md) bounds what a replica keeps pending from
  authors no record names.
- Both halves are always checked. Nothing is accepted on one half.
- A structure outside an event runs the same steps, with the scheme its
  document fixes.

### 3.8 Which structures carry which scheme

| Event kind ([events.md](events.md)) | Accepted before the sunset | Signed before | Accepted after | Signed after |
|---|---|---|---|---|
| 1, device-list event | 2 | 2 | 2 | 2 |
| 2, space event | 2 | 2 | 2 | 2 |
| 4, unit | 0 or 2 | 0 | 2, or 0 if covered | 2 |
| 5, anchor | 2 | 2 | 2 | 2 |
| 6, storage event | 2 | 2 | 2 | 2 |
| 64 to 127, ignorable | 0 or 2 | 0 | 2, or 0 if covered | 2 |

- A verifier takes the allowed schemes from the kind alone, before it opens
  any body. A kind from 7 to 63 states its schemes when it is defined; one
  that decides authority takes scheme 2 only. Until then, step 2 of section
  3.7 allows it scheme 0 or 2, and [events.md](events.md) refuses it as
  `UnknownKind` after its envelope checks.
- **Scheme 2 outside the envelope:** possession statements
  ([identity.md](identity.md)); key-set statements (section 2.7), whatever
  the scheme of the unit that carries one; the founder's root
  statement, a slot's authorization and the device signature in an
  enrolment ([peers.md](peers.md)); space snapshots ([units.md](units.md));
  access requests, lookup prompts, leave requests and leave
  acknowledgements ([admission.md](admission.md)).
- **Scheme 0 outside the envelope,** each verified once, at once, so that a
  later forgery is never verified: account links; head statements; the
  admission transcript; a device's binding to a connection; credential
  proofs and merge statements; ephemeral messages, library tickets and
  device-signed requests.
- **No signature:** wraps and links. They travel only inside scheme-2 space
  events, except the copy of a key wrap an invite drop carries, which
  [ext-invite-links.md](ext-invite-links.md) checks against that event's
  delivery. Each rotation commits to its secrets ([keys.md](keys.md)).

### 3.9 Anchors and coverage

- An event `E` is **covered** for a verifier when an event it accepted under
  scheme 2 names `E` by hash, directly or through a chain of hashes. Only an
  envelope's `prev` and `parents` count; refs are sealed, and coverage MUST
  NOT depend on the keys a verifier holds. The schemes of the events between
  do not matter. Coverage vouches for an event's content, not its
  signature, because an event ID hashes the unsigned event.
- An **anchor** is an event of kind 5 under scheme 2 with an empty body.
  Its parents are the heads its author holds in that log, `prev` among them.
  It changes no state. Replicas verify it as any event and keep it in its
  author's chain; peers store and forward it as they do a unit.
- A device SHOULD write an anchor in a space when it holds scheme-0 events
  of that space that no scheme-2 event it holds covers, at most once per
  `anchor_interval` ([overview.md](overview.md), section 6.8), on the lower
  estimate from its last anchor there. If it holds more heads than one event
  may cite, it first anchors subsets of them, then writes one anchor that
  names those anchors.
- Before the sunset nothing depends on anchors. They let a space that falls
  quiet before the sunset still be verified after it.

### 3.10 The classical sunset

The sunset is a future protocol revision, made before a quantum computer can
forge Ed25519. No signed data holds a date for it, and no device decides it
by its clock. From the sunset, a client:

1. signs every structure under scheme 2;
2. accepts a scheme-0 event only if it is covered; an uncovered one is
   `Uncovered`, kept pending and accepted once a covering event arrives;
3. writes an anchor at once in every space it holds.

A replica keeps every scheme-0 event it accepted before its own sunset. A
replica that joins after it accepts earlier history only as far as scheme-2
events cover it. Whether a scheme-0 unit counts as evidence of a fork
follows the same rule ([events.md](events.md)).

### 3.11 Checking a key-set statement

A replica checks the statement of each unit of type `frasil:key-set` in
the system stream of a space it holds that it keeps and opens, whatever
the unit's verdict ([units.md](units.md), 3.2 A unit, at a member):

```text
check_key_set(unit), in order:
   1. The content is at most 4,083 bytes, read before anything is
      decoded, and is a deterministic CBOR map with keys 1 and 2 only,
      and nothing after it; key 1 is a byte string; key 2 is a byte
      string of 3,373 bytes.                                           else Malformed
   2. statement, key 1, is a deterministic CBOR map whose key 0 is
      unsigned.                                                        else Malformed
   3. version, key 0, is 1.                                            else UnsupportedVersion
   4. Its keys are among 0 to 4; keys 1, 2 and 4 are present; device
      is 32 bytes; seq is unsigned and at least 1; prev is 32 bytes and
      present exactly when seq > 1; entries is an array of 1 to 16
      entries, each an array of an unsigned code from 1 to 65,535, an
      unsigned state 0 or 1, and 32 bytes, strictly ascending by code.  else Malformed
   5. Codes 1, 2, 3 and 4 are present, each bound.                     else Malformed
   6. device is the unit's writer.                                     else Malformed
   7. The Ed25519 half of key 2 verifies strictly over m_ed of tbs
      under the unit's ed (section 3.6).                               else BadSignature
   8. The replica holds an ML-DSA-65 key that, with an X-Wing key or
      none, hashes to the unit's kc (section 2.3, "Keys by their
      hash").                                                          else NoHybridKey
   9. Entries 1, 2 and 3 hold the SHA-256 of the unit's ed, of that
      ML-DSA-65 key and of that X-Wing key; keys with no X-Wing key
      give entry 3 nothing to name.                                    else NotCommitted
  10. The ML-DSA-65 half of key 2 verifies over m_ml of tbs under that
      ML-DSA-65 key.                                                   else BadSignature
```

- Steps 7, 8 and 10 are section 3.7's steps 4 to 6 under scheme 2, so a
  statement is valid only under the keys its device ID commits to.
- **A statement known valid.** After step 6, a replica MAY stop with the
  statement valid, without steps 7 to 10, when its ID is that of the
  replica's pin of the device or of another statement of the device that
  the replica found valid, a conflict kept with the pin among them. The
  ID covers every field of the statement, and section 3.12 reads only
  fields the ID fixes, so such a statement changes nothing that the one
  found valid did not, whatever its signature: `pin_key_set` gives it the
  same outcome, a pin it already holds or a conflict already kept and
  told. A replica that keeps its pins at rest thus verifies again none of
  the statement units it pinned from.
- **A bound on one device's units.** A replica runs steps 7 to 10 on at
  most 16 statement units of one device in one space while it runs: the
  first it meets that reach step 7, each counted once however often
  `NoHybridKey` makes it run them again. It meets a device's units in the
  order of that device's chain in the space, by the unit's `seq` and then
  by event ID: those it checks together, as those one commit keeps or
  those a space holds when it first checks them, in that order, and those
  that arrive apart in that order too as far as the events it holds
  allow. It ignores that device's later statement units in that space
  until it restarts: it checks and pins nothing from them, and reports
  nothing. A unit whose statement the replica knows valid (above) does not
  count, so an honest device, which signs one statement in protocol 1 and
  writes it in a space once each time it holds the space (section 2.7),
  never reaches the bound. A device writes its statement unit before any
  other unit of its in a space (section 2.7), so the first is the lowest
  of its units in its chain there, among the first 16 a replica meets
  unless the device's chain forks at or below it ([events.md](events.md),
  3.5 Chains and evidence of a fork).
  Only a device's own units carry its statements (step 6), so the bound
  on one device's units checks no other device's fewer.
- 4,083 bytes is the largest a signed statement can be (section 2.7), so
  step 1 refuses content that no statement fills before any of it is
  decoded, however large a unit a writer posts.
- A statement that fails is invalid, and nothing else changes: the unit
  stays valid, as a unit whose content is refused does
  ([units.md](units.md), 3.2, step 17). `NoHybridKey` is pending, as for
  any scheme-2 structure, and the check runs again when keys that hash to
  `kc` arrive. A replica keeps, for a device whose statements wait, only
  the `kc` they wait for, however many wait; once it holds keys that hash
  to it, it checks each statement of that device it keeps and has not
  checked.
- A replica that does not open a statement unit reads no statement from
  it, and that is no error: a member admitted without history, for a unit
  written before its admission, unless a body key handed over opens it
  ([admission.md](admission.md), 3.12 Top-ups); a guest, for a unit
  sealed under a state it does not hold ([ext-guests.md](ext-guests.md));
  a peer, which opens no unit. A replica that later opens the unit checks
  it then.
- The unit's verdict does not matter: a statement unit that the
  checkpoint in effect makes late, or that is refused, still carries its
  writer's statement under its writer's signature, and is checked as a
  valid one is. A unit a replica drops as a stranger's
  ([roster.md](roster.md), "Strangers' events") is not kept, and carries
  nothing. A writer never re-submits a statement unit
  ([units.md](units.md), 3.11, "Re-submission").
- A replica checks the statements of the statement units it holds that no
  check has run on, such as those a store kept with no pin of them
  ([at-rest.md](at-rest.md), table `key_set`), at the log's first need:
  the first commit that keeps events of the log, or the first reading of
  a pin or of its conflicts. It runs section 3.12 on those of one device
  in the order of their `seq`, and at one `seq` in the order of its
  chain.
- The check reads only the unit's content, `ed` and `kc`: a statement's
  validity rests on its own signature, so it is the same at every replica
  that opens the unit and holds the keys.

### 3.12 Key-set pins

A replica keeps at most one **pin** per device: the `seq`, ID, `prev` and
entry of code 4 of one valid statement of the device, the latest that this
procedure accepted. For each valid statement `s` of a device, with `p` that
device's pin:

```text
pin_key_set(s, p), in order:
  1. No pin:              s becomes the pin, and nothing else is checked.
  2. s's entry of code 4 is p's.                                       else KeySetConflict
  3. s.seq = p.seq:       s's ID is p's ID.                            else KeySetConflict
  4. s.seq = p.seq − 1:   s's ID is p's prev.                          else KeySetConflict
  5. s.seq = p.seq + 1:   s's prev is p's ID; s becomes the pin.       else KeySetConflict
  6. Any other seq:       nothing.
```

- Step 2 comes first: two valid statements of one device ID that bind two
  continuity keys show two continuity keys under one device ID, whatever
  their `seq`.
- A conflict never replaces the pin, and voids nothing. It is not
  evidence of a fork ([events.md](events.md), "Chains and evidence of a
  fork"), and no event's verdict reads a pin. Two valid statements that
  conflict show that the device signed two key sets, or that both its
  Ed25519 and ML-DSA-65 keys are in other hands; the client tells its
  application. A replica keeps with the pin the first 8 conflicting
  statements of the device, each by its `seq`, its statement ID and the
  space whose unit carried it, in the order found, so that an
  application may ask for them later, and tells the application of each
  it keeps once; past 8 it keeps nothing more, and tells of each other
  once while it runs.
- Only a statement one `seq` above the pin, whose `prev` is the pin,
  replaces it, so every pin descends by `prev` from the first statement
  of the device that the replica pinned. A statement more than one above
  pins nothing until those between are pinned: when a statement becomes
  a device's pin, the replica runs this procedure again on each valid
  statement of that device it keeps whose `seq` is one above the new pin.
  A pin that a statement could replace across a gap would let a holder of
  both signature keys sign one statement at the largest `seq`, below
  which step 6 ignores every later statement of the device, unreported;
  with the `prev` check it must sign each successor in turn, at a `seq`
  where the device's own next statement contradicts it.
- A device pins its own statement when it signs it, so that a valid
  statement of its device ID that it did not sign is a conflict there too.
- Pins are a replica's own. Two replicas may pin different statements of
  one device, and nothing they decide differs. A device keeps its pins at
  rest ([at-rest.md](at-rest.md), table `key_set`). It pins only devices
  whose events it keeps, so devices that a record of a log it holds
  names ([roster.md](roster.md), "Strangers' events"), and no statement
  removes a pin: a pin goes only when no log the device holds keeps an
  event of that device or a record naming it.

## 4. Security considerations

- **Small-order, mixed-order and equivalent keys.** A small-order Ed25519
  key has signatures that verify for many messages under lenient
  verification, and cofactored and cofactorless verification disagree on a
  mixed-order key. An X25519 half with a torsion component makes an
  equivalent second encoding of an X-Wing key: `X25519(s, u(Q + T)) =
  X25519(s, u(Q))` for every clamped `s`. All are refused before any list or
  roster names them, so no rule that compares keys by bytes is fooled and no
  two verifiers disagree.
- **No combiner of Frasil's own.** X-Wing's combiner is part of its security
  proof; a hand-made `KDF(K1 || K2)` does not preserve IND-CCA security in
  general.
- **No weaker suite.** Every wrap is X-Wing, and a recipient with no X-Wing
  key receives nothing. A peer that strips or swaps an X-Wing key changes
  the keys' commitment, so they no longer hash to the holder's device ID,
  and no wrapper seals to them.
- **One name for all of a device's keys.** The device ID hashes the
  Ed25519 key and `kc`, and `kc` hashes the ML-DSA-65 and X-Wing keys, each
  length-prefixed after its own label. Finding a second key set for a
  device ID needs a second preimage of SHA-256, about 2^128 quantum work;
  two key sets under one device ID need a collision, about 2^85, which only
  helps the holder of both. So every record, grant or list that names a
  device ID names exactly one set of keys, whoever wrote it, and no
  verifier needs to trust where it found them.
- **Concatenated signatures.** A scheme-2 signature verifies only if both
  halves verify over the same `tbs`, so a forger must forge both. Nothing is
  derived from the two, so no combiner is needed.
- **Nobody can be framed.** An event ID hashes the unsigned event, so a
  second valid signature makes no new event. Showing a fork needs a second
  event that verifies under the author's keys, which are the keys its
  device ID commits to.
- **A quantum adversary at verification time** can make the Ed25519 half
  for any Ed25519 key it has seen, and nothing more. So it can:
  - sign any scheme-0 structure as any device, and so any unit before the
    classical sunset (below);
  - make a peer store events under any device's `ed` and `kc`, a peer
    checking only the Ed25519 half: a peer keeps one at a used `seq` as it
    keeps any conflict ([peers.md](peers.md)), and a replica finds its
    ML-DSA-65 half `BadSignature`, so it is never evidence and never
    applied;
  - sign scheme-2 events in full as a key set of its own that reuses a
    device's Ed25519 key beside its own ML-DSA-65 key. Their `kc` is its
    own, so their author is another device ID: it holds no grant, list
    entry or slot of the device, shares no chain with it, receives no wrap
    meant for it, and its events are never evidence against it.

  It cannot make a replica accept an authority event, a possession proof or
  fork evidence as a device's whose ML-DSA-65 key it does not hold: that
  needs ML-DSA-65 under the key whose hash is that device's `kc`, so a
  forgery of ML-DSA-65 or a second preimage of SHA-256. The same holds for
  every scheme-2 structure outside an event, each of which names its
  signer by device ID or by `ed || kc`.
- **Units before the sunset.** A quantum adversary can forge a unit's
  Ed25519 signature. The unit does not open from outside the space, but at a
  sequence number its device used it is still evidence of a fork, because
  evidence must not depend on keys held. An insider holding a content key can
  forge a unit that opens. Authority events stay safe.
- **Symmetric primitives against a quantum adversary.** Content, names,
  links, records at rest and every key derivation use 256-bit keys with
  XChaCha20-Poly1305, HMAC-SHA256 and HKDF-SHA256. Against a quantum
  adversary these are assumed to keep about 128 bits of security, the cost
  of Grover's search over a 256-bit key; nothing in the text rests on more.
- **Coverage rests on SHA-256.** An uncovered event passes for covered only
  with a second preimage of an event ID, about 2^128 quantum work. Two
  events under one ID need a collision, about 2^85 quantum work, which only
  the author could use, against its own events.
- **What a key-set statement protects.** A statement verifies only under
  both halves of scheme 2 under the keys its device ID commits to, so until
  both Ed25519 and ML-DSA-65 are broken only the device makes one. A
  replica that pinned a device's statement before that keeps the
  continuity key the device bound, and no later statement moves it
  (section 3.12), so it can tell the device's own continuity key from one
  a forger binds afterwards. SLH-DSA rests only on its hash functions, so
  it can hold when both lattice and elliptic-curve assumptions fail.
- **Pins cannot be pushed out.** A pin's value is its age: it must have
  been taken before a break. The `key_set` table has no bound that a put
  could pass, and a pin is deleted only when no log the device holds
  keeps an event of its device or a record naming it
  ([at-rest.md](at-rest.md), "Tables"). A device pins only devices whose
  events it keeps, so the table never holds more pins than devices that
  the logs it already stores name, and an adversary that breaks both
  signature algorithms and mints device IDs by the thousand, granted by
  forged authority events, fills the table no faster than it fills those
  logs, and deletes no pin by it.
- **What statements cost others.** Only a device's own keys sign a valid
  statement of its device ID, so a device costs other replicas only
  through its own statements, and no statement of one device moves or
  reports on another's pin. A device that writes statement units beyond
  its rule above is refused by no replica, since the system type decides
  no verdict: each such unit is stored, forwarded and counted against its
  space's quota as any unit is, within a unit's 1,048,576 bytes
  ([units.md](units.md), "Limits"). A replica decodes at most 4,083 bytes
  of one (section 3.11, step 1), and spends on it at most one scheme-2
  verification beyond its envelope's: none when it knows the statement
  valid, as one its pin at rest holds, and none past the first 16
  statement units of one device in one space while it runs (section
  3.11). Units are signed under scheme 0 until the classical sunset, so a
  holder of a device's Ed25519 key alone can write statement units of
  that device that fail at step 10 and use up its 16 checks in a space. It
  can do so only with units after the device's own statement unit in the
  device's chain, which a replica checks first, or by forking the chain at
  or below it, which is evidence of a fork against the device
  ([events.md](events.md), 3.5 Chains and evidence of a fork). Replicas
  that hold different events of the device may still check different
  units, which changes only what they pin, never a verdict. Each is also
  a unit of the system
  stream, which a replica judges with the space's own events rather than
  with a document's content, so a device's first unit in a space costs
  each replica one such judgement beyond that unit's own, and a device
  that writes many statement units costs one each, as any unit of the
  system stream does. A replica keeps each valid statement of a device
  that it holds a unit of, indexed by `seq`, to run `pin_key_set` again
  once the pin reaches it: a pin that moves reruns only the statements
  one above it, so many statements of one device cost memory in
  proportion to their units and work in proportion to the pins they move.
  Statements that wait for keys cost one entry per device, and a lookup
  of those keys per commit, until they arrive. Each statement that
  conflicts is one report to the application, about that device alone,
  and a pin keeps at most 8 of them.
- **What it does not protect.** A verifier that never pinned the device's
  statement before the break has nothing to compare a forger's with.
  Content already wrapped to the device's X-Wing key stays as safe as
  X-Wing is; a statement changes no wrap. A compromised device, or a
  stolen identity seed, gives its holder the continuity key too, since it
  derives from that seed, and the holder signs statements as the device
  does. `seq` and `prev` order a device's own statements; they do not
  hold against a holder of both signature keys, who can sign any `seq`
  and any `prev`. Such a holder can extend a pin with statements of its
  own, each the successor of the last, binding the pinned continuity key
  and other entries under codes from 5 up, which give no authority in
  protocol 1; the device's own next statement is reported as a conflict
  only at a replica whose pin is then at most one `seq` past it, and is
  ignored at one whose pin is further on. Only the pinned continuity key
  holds against such a holder.
- **Who no one pins.** A verifier pins a device only from the statement
  units it opens in the spaces they share in which the device writes
  units. A member at `read`, which writes no unit, a device that writes
  no unit in a space the verifier holds, and a recovery key, which writes
  in no space, are pinned by no one. A recovery key has no continuity key
  at all (section 2.7), so a person left with only a recovery sheet has
  none either: the device the sheet signs into the list has its own, from
  its own identity seed, and is a new device to every pin.
- **Who is not pinned yet.** A device writes a statement in a space once
  (section 2.7), so a verifier that cannot open that unit learns nothing
  of the device's statement from that space. A device admitted without
  history holds no statement written before its admission, and pins a
  device from the next statement that device writes in a space they
  share: its statement written with its first unit in another space they
  share, or a statement of a higher `seq`, which a device signs only once
  its key set changes and so never in protocol 1. The same holds for a
  member that starts from a checkpoint, or from a space snapshot, whose
  base follows a device's statement unit and which does not hold that
  unit; for a guest, for the units it cannot open; and for a peer, which
  opens no unit and pins nobody. Until then such a verifier has nothing
  to compare a forger's statement with ("What it does not protect",
  above).
- **Why the continuity key signs nothing here.** A key only a statement
  binds gives no authority in protocol 1, so a forger that binds keys of
  its own after a break gains nothing, and no verdict depends on SLH-DSA.
  An SLH-DSA-SHA2-192s signature is 16,224 bytes: with an envelope around
  it, a device-list event or an anchor that carried one would exceed the
  16,384 bytes such an event may hold ([events.md](events.md), "Limits").
- **A rollback is reported, not evidence.** Evidence of a fork voids an
  author's events, and replicas that hold the same events must agree on
  it ([events.md](events.md)). A statement's `seq` belongs to no log's
  chain, a statement travels in many logs, and a replica that lacks key
  sets never reads one, so two statements at one `seq` void nothing: the
  pin keeps the first, and the client reports `KeySetConflict`. Changing
  validity on it would be a new protocol ([overview.md](overview.md),
  section 5.6).
- **Secrets stay on the device.** A continuity key's secret key, like an
  expanded ML-DSA-65 secret key, is derived when used and never exported,
  stored or logged. The identity key's secret scalar and nonce prefix are
  the two halves of SHA-512 of the identity seed (RFC 8032, section
  5.1.5); the continuity key's components are HKDF-SHA256 of the same seed
  under a label of their own. Neither is computable from the other without
  the seed, so a holder of one learns nothing of the other. A passkey
  member's identity seed and continuity bytes are two HKDF-Expand outputs
  of one key under different labels ([identity.md](identity.md), "Passkey
  members"), and are independent in the same way.
- **A peer does not read the statement.** A statement unit is sealed as
  any unit is, so a peer cannot read the statement, and learns nothing of
  the keys it names. It can recognise the unit, though: a unit of the
  system stream of about 4 kilobytes, the device's unit just before its
  first unit in the space, at the `seq` before it and the `prev` it
  names, sent with it, once per device and space while the device holds
  the space. That tells a peer that the unit is a statement and that the
  device implements key sets, which the statement's hashes of keys that
  never change would add nothing to.
- **What this does not defend against:** a valid key held by someone who
  should not hold it; a key that leaks after it was listed; a compromised
  device, which signs both halves. A device ID shows which keys a device
  has, not that a device holds them: a record can name a device ID whose
  keys no single party holds, and such a device signs nothing and opens
  nothing ([roster.md](roster.md), "Security considerations").

## 5. Test vectors

[crypto.json](vectors/crypto.json):

- `labels`: section 2.6's labels in hex, the purpose and reserved strings,
  and that none equals or prefixes another. `sizes`, `suites`, `schemes`.
- `ed25519_keys`: valid keys; the eight small-order points; every
  non-canonical encoding with `y < 19`, with each sign bit; both encodings
  with `x = 0` and the sign bit set; three mixed-order points; a non-point;
  a 31-byte string; with each step's result.
- `x25519_keys`: valid keys; the five small-order u-coordinates; bit 255
  set; four values of `p` or more; a twist point; a mixed-order point; a
  31-byte string. `x25519_at_use`: a valid pair and two all-zero results.
  `xwing_keys`: one key accepted and four refused.
- `wycheproof`: Wycheproof's X25519 and Ed25519 files at commit
  `3fa63dd0344abb611f1fb1d77e119938603ea230`, with their SHA-256 and
  Frasil's verdict on each test; keys Wycheproof calls valid that are not of
  order `ℓ` are refused here, by design.
- `fixtures`: two devices built by section 2.3's fixture derivations, each
  with its `kc` and device ID; a recovery agent's `kc` with no X-Wing key.
- `device_ids`: the `kc` and the device ID of a device, a recovery agent and
  an administrator pseudonym, each hash's input written out, and a device's
  Ed25519 key beside another device's ML-DSA-65 and X-Wing keys, which is
  another device ID.
- `wraps`: a bundle wrap to a device, a passkey member, a recovery key and an
  invite key, with encapsulation randomness, info, `enc` and ciphertext.
  `wrap_refusals`: the X25519 suite, an unknown suite and version, a
  truncated wrap, a wrong length, another recipient, another space.
- `kind_policy`: section 3.8's table.
- `signatures`: a space genesis, a key event, an anchor and a device-list
  genesis under scheme 2, and units under schemes 0 and 2, each with `tbs`,
  the signed event and its ID, and for scheme 2 `m_ed`, `m_ml`, `M'` and
  both halves.
- `signature_refusals`: an unknown scheme; scheme 1; scheme 0 on a space
  event, a device-list event and an anchor; an Ed25519 half alone; wrong
  lengths; no ML-DSA-65 key held; an ML-DSA-65 key whose hash is not the
  event's `kc`; a stranger's forgery; a forgery that reuses a device's
  Ed25519 key under a `kc` of its own, accepted as another device ID, and
  the same forger's event under the device's own `kc` (`BadSignature`);
  each half over the other's message,
  or altered; the ML-DSA-65 half over bare `tbs`; halves of two events;
  another key or author; altered `tbs`; an unreduced `S`; a small-order
  `R`; a scheme-0 unit before and after the sunset, covered and not.
- `coverage`: units under an anchor, a unit after the last anchor, a forged
  branch no scheme-2 event names, and a unit held from before the sunset,
  each before and after the sunset.
- `mldsa65_known_answers`: a subset of Wycheproof's ML-DSA-65 signing (from a
  seed) and verification tests, at the same commit.
- `continuity_keys`: SLH-DSA-SHA2-192s's sizes; a subset of NIST's ACVP
  tests for SLH-DSA-SHA2-192s at commit
  `c719d09ba78c58c8a2083f0967c23fafb2e088bc`, every key-generation test,
  three deterministic signing tests (two of the internal interface, one of
  the external with a context) and seven verification tests (one valid, six
  refused, one of each reason), with Frasil's verdict on each; the empty
  message signed and verified under the components `0x00` to `0x47`, with
  the public key and the signature's SHA-256; and three devices' and three
  passkey members' continuity keys, the all-zero identity seed and the
  all-zero PRF output and person ID among them, each with `prk`, the HKDF
  info, the 72 bytes, the three components, `PK`, the hash in entry 4 and
  the SHA-256 of the signature that checks the derivation.
- `key_set_statements`: the algorithm codes, and a device's three
  statements with their bytes, IDs, `tbs` and signatures: at `seq` 1
  (190 bytes, 3,571 signed), at `seq` 2 with `prev` (225 and 3,606), and
  the largest, of 16 entries with codes 65,524 to 65,535 at `seq`
  2^64 − 1 (701 and 4,083); and 4,083, the most bytes a signed statement
  can be. A statement unit carrying one is among
  [units.json](vectors/units.json)'s `units`.
- `key_set_checks`: section 3.11 on thirty-eight units' contents, each
  with its writer's `ed` and `kc` and the keys the replica holds: four
  statements accepted, among them an unassigned code 5, retired, which is
  carried, and the largest, of 4,083 bytes; and refusals at each of the
  ten steps, among them 4,084 bytes, a content that is not deterministic
  CBOR, a version 2, 17 entries, a code of 65,536, a statement of another
  device in this device's unit, the Ed25519 half altered, no keys for
  `kc`, an entry naming another ML-DSA-65 key, and the ML-DSA-65 half
  altered.
- `key_set_pins`: section 3.12 on thirteen sequences of pins and
  statements, a case of each step's outcome, and a statement past a gap
  that waits and is run again, alone and in turn with a second.

Before it writes any statement, an implementation MUST match the whole of
`continuity_keys` (section 2.7, "Known answers"): the key-generation,
deterministic signing and verification answers, the empty-message answer,
and each step of both derivations, the SHA-256 of the signature that checks
each derivation included.
