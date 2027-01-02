# Admission
Protocol 1. Vectors: [admission.json](vectors/admission.json).

This document specifies how someone outside a space comes in, and how a new
device joins a person's device list: the admission event, the mutual
admission code and its exchange, nearby pairing, the setup code, lookups,
the welcome, the newcomer's snapshot and top-ups, access requests, and how
a member that does not administer leaves by a leave request. It
builds on [overview.md](overview.md), [crypto.md](crypto.md),
[identity.md](identity.md), [roster.md](roster.md), [keys.md](keys.md),
[units.md](units.md) and [transport.md](transport.md).

## 1. Overview

- **Admission is one roster event** that grants the newcomer. It rests on a
  compared **admission code**, a **lookup** through an account (shown as
  unverified), or a printed **setup code**. An `add` to a person's list is
  approved by the same code.
- **The code is mutual.** The joiner commits before the approver answers,
  then reveals. Six digits over both sides' fields authenticate each side
  to the other, and a relay gets one guess. Messages after the first are
  sealed to fresh X-Wing keys of the exchange, which runs through an
  exchange mailbox on any always-on peer, over a nearby connection, or both.
  A person's new device can be added over a direct connection alone, with
  no peer.
- **A newcomer** receives a **welcome** with a copy of its wrap, and starts
  from a space snapshot; writers top up the body keys it lacks.
- **A member that does not administer leaves by request.** It signs a
  **leave request** for the administering devices, which remove it after
  their rank delay if roster.md lets them remove it; from then on it seals
  nothing in the space.

## 2. Formats

### 2.1 The admission event

An admission is one roster event ([roster.md](roster.md)) whose changes
grant the newcomer: a person at `read` or `write`, with its list heads in
the refs; a device at any level, by its device ID, with the keys it
commits to; a device with `session`, a guest
([ext-guests.md](ext-guests.md)); or a space at `read` or `write`. It is
valid or void as a whole, by roster.md's rules.

Each grant's `via` ([roster.md](roster.md)) records what the admission
rests on. It is shown and never checked.

| `via` | Rests on | Signed by |
|---|---|---|
| `code` | a compared admission code (section 3.2), or a setup code (section 3.8) | the approver |
| `link` | an invite link ([ext-invite-links.md](ext-invite-links.md)) | the invite key, in its successor |
| `lookup` | an account's answer, with no code (section 3.9) | an administering device |
| `none` | no admission step: a founder, an administrator's own new device, an access request answered from a roster both read (section 3.14), a direct device member of another space (section 3.16), whether its welcome goes over a member connection or through a peer | an administering device |

A grant's `via` records the step taken in that space. A grant that rests
on another space's roster, by a device ID read from it, is `none`
whatever `via` the other space's grant carries: that `via` records how the
other space admitted the device, and stays there. A change of an existing
member's level, such as a raise to `administer`, admits no one: it carries
no `via`, and the member keeps the one it was granted with
([roster.md](roster.md), 2.3 Changes).

A client offers "with history" to a person, a device member and a guest,
and lets the administrator ask for "from now on" instead. In a carve-out it
offers a device member "from now on" unless the administrator asks for
"with history", and admits the guest "from now on" always
([roster.md](roster.md), 2.3 Changes, "History";
[ext-restricted-spaces.md](ext-restricted-spaces.md), 3.6 Carve-out
administration and the guest). An admission from now on is a break
([keys.md](keys.md)).

**Replacing a person** ([roster.md](roster.md), "Replacing a person"). A
client MUST sign a replacement only after a compared code with the new
person, with the offer's `replaces` set and `via` = `code`; never after a
lookup or a link, which would let a stolen account or a leaked link take a
person's place. Replicas do not check this.

### 2.2 Exchange values

**J**, the **joiner**, is the device that comes in: a person's new device
(ctx `0x01`), or, for a space (ctx `0x02`), a device or one device of a
person. **I**, the **approver**, is an active list member of the person (ctx
`0x01`) or an administering device of the space (ctx `0x02`).

| Name | Bytes | Chosen by | Meaning |
|---|---|---|---|
| `ctx` | 1 | J | `0x01`: joining a person's device list; `0x02`: joining a space |
| `request` | 16 | J, random; or I, in a prompt (section 3.9) | the exchange's ID, which names its exchange mailbox |
| `expires_at` | u64 | J | J's wall clock plus `admission_code_lifetime`; 0 in the setup flow |
| `eph_J`, `eph_I` | 1,216 | each side, fresh | X-Wing public keys that the exchange's messages are sealed to |
| `nonce_J`, `nonce_I` | 32 | each side, random | the two contributions |
| `display_J`, `display_I` | 0 to 256, UTF-8 | each side | what the other side shows about it, opaque to Frasil |
| `log` | 32 | I | the space ID, or for ctx `0x01` the person ID |
| `heads` | 1 to 256 event IDs | I | the heads of that log in I's view |
| `approver` | 32 | I | I's device ID |
| `offer` | bytes | I | section 2.4; empty for ctx `0x01` |
| `channel` | 0 or 32 | both | the direct connection's channel value; empty through a mailbox |

`channel` is [transport.md](transport.md)'s channel binding of the direct
connection both sides share (the TLS exporter on the iroh binding). A man
in the middle of a direct link holds two TLS sessions, so the two sides'
values differ and so do their codes.

### 2.3 The transcript and the code

```text
heads_hash(log, heads)
           = SHA-256("frasil/admission/heads/v1" || field(log) || u16be(n)
                     || the n heads, ascending, 32 bytes each)

J_fields   = u8(ctx) || request || u64be(expires_at) || field(eph_J)
             || u8(joiner_type) || joiner || field(display_J)
  joiner_type 0, a device:  joiner = the device's device ID (crypto.md)                32 bytes
  joiner_type 1, a person:  joiner = person ID || heads_hash(person ID, list heads)    64 bytes
                            (ctx 0x02 only)

I_fields   = u8(ctx) || log || heads_hash(log, heads) || approver
             || field(eph_I) || field(offer) || field(display_I)

commitment = SHA-256("frasil/admission/commit/v1" || field(J_fields) || nonce_J)
code_hash  = SHA-256("frasil/admission/code/v1" || field(J_fields) || field(I_fields)
                     || field(channel) || nonce_J || nonce_I)
code       = u64 of code_hash[0..8], big-endian, mod 1,000,000, as six digits
```

- Every field has a fixed length or a length prefix, so each input parses
  one way. A device's three public keys, every key its `add` or grant
  will name, enter through its device ID, which commits to all three
  ([crypto.md](crypto.md), "A device's keys"). The code thereby
  authenticates the very device ID the approver then grants or adds, and
  the joiner finds it in the grant (section 3.3).
- The code hash takes `nonce_J` itself, not only the commitment: the
  commitment is public once sent, and a code computed from it and `nonce_I`
  alone could be predicted by the relay before it chose what it sends the
  joiner.
- A client shows the code as two groups of three digits, such as `052 972`,
  and the person compares all six. Nobody types it. The bias of the modulo
  is below 10^-13.

### 2.4 The offer

For ctx `0x02`, the offer is a deterministic CBOR map whose keys are the
roster's change keys ([roster.md](roster.md)):

| Key | Field | Rule |
|---|---|---|
| 2 | `level` | required; `administer` only for a device joiner without `session` |
| 3 | `capabilities` | optional; as roster.md |
| 4 | `label` | optional; 1 to 64 bytes |
| 5 | `history` | required; 0 from now on, 1 with history |
| 7 | `session` | optional, bytes(16); a device joiner only |
| 8 | `replaces` | optional, bytes(32); a person joiner only |
| 13 | `expires_at` | optional; only with `session` ([ext-guests.md](ext-guests.md)) |

Any other key, or a value outside these rules, is `Malformed`. For ctx
`0x01` the offer is empty. `via` is not in the offer: an admission by code
is `via` = `code`.

### 2.5 Messages

Every exchange message, on any path, is:

```text
message = u8(1) || u8(type) || request (16) || body
```

| Type | Name | From | Body | At most |
|---|---|---|---|---|
| 1 | Request | J | in the clear | 4,096 bytes |
| 2 | Response | I | sealed to `eph_J` | 262,144 bytes |
| 3 | Reveal | J | sealed to `eph_I` | 262,144 bytes |
| 4 | List | J, a person joiner | sealed to `eph_I` | 262,144 bytes |
| 5 | Result | I | sealed to `eph_J` | 262,144 bytes |
| 6 | Cancel | either | empty | 4,096 bytes |
| 7 | Join | a person's device (section 3.9) | sealed to the approver's X-Wing key | 262,144 bytes |
| 8 | Hello | a headless device (section 3.8) | in the clear | 262,144 bytes |
| 9 | Offer | I (section 3.8) | sealed to `eph_J` | 262,144 bytes |
| 10 | Welcome | I, ctx `0x01` on a direct connection (section 3.4) | sealed to `eph_J` | 262,144 bytes |

Reading a message, in order: at least 1 byte (else `Malformed`); byte 0 is
1 (else `UnsupportedVersion`); at least 18 bytes and a known type (else
`Malformed`); within its type's limit (else `TooLarge`); a Cancel has no
body (else `Malformed`).

### 2.6 The seal

A sealed body has [crypto.md](crypto.md)'s wrap layout ("The X-Wing wrap"):

```text
sealed body = 0x01 || u16be(0x647a) || enc (1,120) || ciphertext
(enc, ciphertext) = HPKE-Seal(recipient's X-Wing key,
                              info = "frasil/admission/seal/v1" || u16be(0x647a)
                                     || request || u8(type),
                              aad = "", plaintext)
```

It opens by crypto.md's "Opening a wrap", with step 5 requiring at least
1,139 bytes. The info binds the exchange and the message type, so no
sealed body moves to another exchange or reads as another message. The
recipient's key is bound by X-Wing itself. Each side makes a fresh X-Wing
key pair per exchange, keeps its seed in memory only, and forgets it when
the exchange ends. A Join is sealed the same way to the approver's own
X-Wing key.

### 2.7 Bodies

Each is a deterministic CBOR map with exactly the keys listed; anything else
is `Malformed`.

- **Request**, in the clear: `{1: ctx, 2: expires_at, 3: commitment (32),
  4: eph_J (1,216)}`.
- **Response**: `{1: nonce_I (32), 2: log (32), 3: heads (1 to 256 IDs,
  strictly ascending), 4: approver (32), 5: eph_I (1,216), 6: offer
  (bytes), 7: display_I (text)}`.
- **Reveal, a device**: `{1: nonce_J, 2: 0, 3: identity (32), 4: mldsa
  (1,952), 5: xwing (1,216), 6: possession (3,373; ctx 0x01 only),
  7: display_J}`. `identity` is the device's Ed25519 key. `possession`,
  for ctx `0x01`, is the device's proof over the possession statement for
  the Response's `log`, the person ID, with the Response's `approver` as
  adder ([identity.md](identity.md)), which the device signs only after the
  Response. A device joining a space signs no statement over its keys: its
  device ID, in the committed `J_fields`, is what the grant names.
- **Reveal, a person**: `{1: nonce_J, 2: 1, 7: display_J, 8: person ID (32),
  9: list heads (1 to 256 IDs, strictly ascending)}`.
- **List**, and the **Result for ctx `0x01`**: `{1: 1, 2: [signed
  device-list events]}`: every event of the person's list the sender holds,
  in a Result the new `add` included.
- **Result for ctx `0x02`**: a welcome (section 2.10).
- **Hello**: `{1: eph_J, 2: identity, 3: mldsa, 4: xwing, 5: display_J}`.
- **Offer**: `{1: log, 2: heads, 3: approver, 4: eph_I, 5: offer,
  6: display_I, 7: mac (32)}`.
- **Welcome**: a welcome (section 2.10).

### 2.8 The QR code

A joiner shows where its exchange mailbox is:

```text
text = "FRASIL-ADMIT:" || base32(CBOR {1: 1, 2: ctx, 3: request (16),
                                       4: commitment (32), 5: location (text)})
```

Base32 is RFC 4648's, upper case, without padding, so a QR code's
alphanumeric mode carries it. `location`, 1 to 512 bytes, is a peer's URL or
a nearby endpoint as [transport.md](transport.md) writes it. Reading, in
order: the prefix and base32 that re-encodes to itself (else `Malformed`);
key 1 is 1 (else `UnsupportedVersion`); the other keys and lengths (else
`Malformed`).

### 2.9 The setup code

```text
setup code = u8(1) || the device's device ID (32) || setup secret (16)                49 bytes
text       = "FRASIL-SETUP:" || base32(setup code)
setup tag  = SHA-256("frasil/admission/setup-tag/v1" || setup secret)[0..8]

J_fields   = section 2.3, with ctx 0x02, expires_at 0, joiner type 0
I_fields   = section 2.3
mac        = HMAC(setup secret, "frasil/admission/setup/v1" || field(J_fields)
                                || field(I_fields) || field(channel))
```

Base32 is as in section 2.8. Reading the text, in order: the prefix and
base32 that re-encodes to itself (else `Malformed`); byte 0 is 1 (else
`UnsupportedVersion`); 49 bytes (else `Malformed`). In setup mode the device
announces itself nearby under the name `setup-` followed by the setup tag
in lower-case hex, 22 characters.

### 2.10 The welcome

```text
welcome = CBOR {1: 1, 2: space ID (32), 3: event ID (32), 4: key name (bytes),
                5: grant key name (bytes; empty if none), 6: bundle wrap (1,236),
                7: approver (32), 8: [peer hints: 0 to 8 texts of 1 to 512 bytes],
                9: snapshot (64; optional), 10: unhosted (1; optional)}

sealed welcome = 0x01 || u16be(0x647a) || enc (1,120) || ciphertext
(enc, ciphertext) = HPKE-Seal(device's X-Wing key,
                              info = "frasil/welcome/v1" || u16be(0x647a) || device ID (32),
                              aad = "", welcome)
```

`event` is the space event whose delivery holds the wrap: the admitting
event or a later delivery. The key names are that delivery's
([keys.md](keys.md)). `snapshot`, present only for an admission from now
on, is the locator of the newcomer's snapshot (section 3.11). Each **peer
hint** is the origin of an always-on peer of the space, as a URL such as
`https://peer.example`, which the newcomer reaches by the server binding
or through that origin's discovery ([transport.md](transport.md), "The
server binding"). The approver names
the peers it syncs the space with; where it knows the space's home peer
([ext-libraries.md](ext-libraries.md), "The home peer"), that peer's URL
comes first. A newcomer ignores a hint that is not such a URL.
`unhosted`, of 1, is present exactly when the space's genesis's
descriptor carries key 5 ([roster.md](roster.md), "The space descriptor";
[ext-unhosted-spaces.md](ext-unhosted-spaces.md)): its signer sets it
from that descriptor, never from anything else, and a welcome that
carries it names no peer. Every client reads it, and presents nothing of
a space whose welcome carries it to a peer (ext-unhosted-spaces.md,
section 3.2). A client that reads keys 1 to 9 only refuses such a
welcome as `Malformed`, and so never follows the space. Once the newcomer
reads the genesis, a welcome whose key 10 disagrees with its descriptor,
present for a space whose descriptor lacks key 5 or absent for one whose
descriptor carries it, is refused (`MarkMismatch`), as a welcome whose
other checks fail is. A member
MAY keep the hints it was welcomed with, in its `peers` table
([at-rest.md](at-rest.md), "Tables"), and try them when a peer answers
`moved` ([peers.md](peers.md), "Refusal codes"). A sealed
welcome opens by crypto.md's "Opening a wrap", with step 5 requiring at
least 1,139 bytes and the info naming the device's own device ID; then
the map reads (else `Malformed`). As an exchange's Result or Welcome
message, the welcome is sealed as section 2.6 says instead.

### 2.11 The lookup prompt and the Join

```text
prompt = CBOR {1: 1, 2: reference (16 random bytes), 3: approver's device ID (32),
               4: approver's X-Wing key (1,216), 5: display_I (text), 6: [peer hints]}
signed prompt = CBOR {1: prompt (bytes),
                      2: the approver device's scheme-2 signature over
                         "frasil/admission/prompt/v1" || field(prompt)}
join   = CBOR {1: reference (16), 2: person ID (32), 3: [signed device-list events],
               4: display_J (text)}
```

The Join travels as a message of type 7 whose `request` is the reference,
sealed by section 2.6 to the prompt's X-Wing key.

### 2.12 The access request

```text
request = CBOR {1: 1, 2: target space ID (32), 3: carrier space ID (32),
                4: requester member [type 0 or 1, ID], 5: requesting device's device ID (32),
                6: level asked for (0 read, 1 write), 7: note (text, 0 to 256 bytes; optional),
                8: request ID (16)}
signed  = CBOR {1: request (bytes),
                2: the device's scheme-2 signature over "frasil/access-request/v1" || field(request)}
```

A **welcome request** (section 3.14, "Welcome requests"):

```text
request = CBOR {1: 1, 2: space ID (32), 3: requesting device's device ID (32),
                4: request ID (16), 5: reason (1: its own erasure is late at a peer)}
signed  = CBOR {1: request (bytes),
                2: the device's scheme-2 signature over "frasil/welcome-request/v1" || field(request)}
```

### 2.13 The leave request

```text
request = CBOR {1: 1, 2: space ID (32), 3: member [type 0 or 1, ID],
                4: the member's grants in force (1 to 64 event IDs, strictly ascending),
                5: request ID (16 random bytes), 6: the signing device's device ID (32)}
signed  = CBOR {1: request (bytes),
                2: the device's scheme-2 signature over
                   "frasil/leave-request/v1" || field(request) (3,373)}
```

`member` is the leaver's own device member, or for a person that leaves,
the person; the signing device is the member, or a list member that signs
for the person (section 3.17, step 6). Naming grants, not a time, means a request cannot remove the member
again after a re-grant.

The content name `frasil/leave-request` names a signed leave request, as a
device mailbox item ([transport.md](transport.md)) and as an ephemeral
message ([ext-ephemeral.md](ext-ephemeral.md)). Its label, from
[crypto.md](crypto.md)'s registry, is `frasil/leave-request/v1`.

A **leave acknowledgement** (section 3.17, "The answer"):

```text
done   = CBOR {1: 1, 2: space ID (32), 3: request ID (16),
               4: the signing device's device ID (32)}
signed = CBOR {1: done (bytes),
               2: the device's scheme-2 signature over
                  "frasil/leave-done/v1" || field(done) (3,373)}
```

The signing device is the administering device that answers, and the
request ID is the one the leave request named. The content name
`frasil/leave-done` names a signed leave acknowledgement, as a device
mailbox item only. Its label is `frasil/leave-done/v1`.

A **decline notice** (section 3.10, "The person's other devices"):

```text
notice = CBOR {1: 1, 2: space ID (32),
               3: the person's grants in force (1 to 64 event IDs, strictly ascending),
               4: the person's most senior grant in force (32), one of key 3's,
               5: notice ID (16 random bytes), 6: person ID (32),
               7: the signing device's device ID (32), 8: expires_at (unsigned)}
signed = CBOR {1: notice (bytes),
               2: the device's scheme-2 signature over
                  "frasil/welcome-declined/v1" || field(notice) (3,373)}
```

The signing device is a device of the person that declined a held space
under a grant of the person; key 3 holds the grants its leave request for
the person named, and key 4 the grant by which the space's roster reached
the person, as a `forgotten` record names it. `expires_at` is a wall-clock
instant in whole seconds ([overview.md](overview.md), 6.6 Instants
exchanged between parties). A notice travels only as the content of a
`frasil:welcome-declined` unit in the system stream of the person's
personal space ([units.md](units.md), "Frasil's own units"), never as a
device mailbox item or a message. Its label is
`frasil/welcome-declined/v1`.

### 2.14 Error classes

The classes of [overview.md](overview.md), "Error classes", and these, all
of sort decision but `Left`, which is a report:

| Class | Meaning |
|---|---|
| `Replayed` | a Request whose ID the approver has answered |
| `CommitmentMismatch` | a Reveal that does not open the Request's commitment |
| `Mismatch` | the person says the codes differ; at I, J's Cancel once the code is shown, which J sends only then, when nothing I signed stays in force (section 3.2, "While the person compares", "A Cancel after the Result") |
| `BadList`, `ListMismatch` | a person joiner's list that is not a valid list, or not the committed one |
| `WrongApprover`, `WrongSpace`, `NotFollowing`, `WrongMember`, `OfferMismatch` | a grant or `add` other than the one the code authenticated |
| `Forgotten` | a welcome of a space the device forgot, which rests on the admission it forgot the space under (section 3.10, "The forgotten list") |
| `MarkMismatch` | a welcome whose key 10 disagrees with its space's genesis (section 2.10) |
| `Held` | a welcome whose checks passed and whose space the device holds for its application, or would hold with 64 held already, when it forgets the space (section 3.10, "A welcome held for the application") |
| `WrongPerson`, `NotInList` | a ctx `0x01` Response or Result for another person than the one expected, or a Result whose `add` is not valid |
| `Cancelled` | at J, I's Cancel of the exchange; at I, J's Cancel before the code is shown (section 3.2, "While the person compares"); or a peer's refusal of a message for an exchange mailbox a Cancel marked (section 3.6) |
| `MailboxInUse`, `UnknownMailbox`, `Duplicate`, `OutOfOrder`, `RateLimited`, `MailboxFull` | a peer's refusal of an exchange message |
| `SetupMismatch`, `BadMac`, `Provisioned` | the setup flow |
| `WrongSpace`, `NotTheMember`, `Stale` | a leave request for another space, signed by a device that is not the member's, or whose grants are not the member's grants in force (section 3.17) |
| `Left` | why this device seals nothing in a space: it has sent a leave request for its device member or its person (section 3.17) |
| `UnknownRequest` | a leave acknowledgement for no request the device keeps unanswered in the space or in a pending decline of it, or from a device the request was not sealed to (section 3.17; section 3.10, "A declined welcome") |
| `UntrustedSigner` | [identity.md](identity.md)'s class, for a decline notice whose signing device the receiving device's own person's merged list does not vouch for (section 3.10, "The person's other devices") |

A decline notice also takes `WrongPerson`, for a notice of another person
than the receiving device's, `Replayed`, for a notice whose ID the device
has taken, and [overview.md](overview.md)'s `Expired`, all of sort
decision.

A leave request also takes two of [roster.md](roster.md)'s classes as a
decision on the request: `NoSuchMember`, for a member not in the merged
roster, and `HigherRank`, for an administrator whose rank is above the
deciding device's (section 3.17, steps 5 and 8). A leave acknowledgement
takes roster.md's `NotAnAdministrator`, for a signing device that the
leaver's merged roster neither holds at `administer` nor names as the author
of a removal of the request's member (section 3.17, "An acknowledgement at
the leaver", step 5), which a decliner, whose `declined` record stands for
its roster, never gives ("At a decliner").

A peer's refusals of exchange messages travel as [transport.md](transport.md)
says, with these reason codes: `malformed` 400, `mailbox_in_use` 409,
`unknown_mailbox` 404, `expired` 410, `cancelled` 410, `duplicate` 409,
`out_of_order` 409, `rate_limited` 429, `mailbox_full` 503.

## 3. Procedures

### 3.1 The joiner

```text
start:
  1. display_J is at most 256 bytes of UTF-8.                          else Malformed
  2. Draw request and nonce_J, and a fresh X-Wing key pair eph_J.
     expires_at = the wall clock + admission_code_lifetime.
  3. Send the Request. Keep J_fields, nonce_J and the seed in memory only.

on a Response:
  4. Ignore it past expires_at, after a Response was accepted, or if it
     does not open and read, if eph_I fails crypto.md's X-Wing key
     check, or if its offer does not suit this joiner.
  5. A new device (ctx 0x01) that expects a person: log is that
     person ID.                                  else Cancel; WrongPerson
  6. Accept it. Send the Reveal. Show the code and display_I.
  7. If the person says the codes differ: send Cancel and forget the
     request. If they match, a person joiner sends its List (3.5).

on a Result: section 3.3 (ctx 0x02) or 3.4 (ctx 0x01).
```

The joiner reveals once per request, only after a Response, and only for
the first it accepts. It never reuses `request`, `nonce_J` or an ephemeral
key.

Step 5 runs before the new device signs anything over `log`. Its Reveal's
possession proof names `log` and the approver, so only that person's list
can take an `add` of it, and only from that approver; a device that refuses
at step 5 has revealed nothing: no list changes. A client that knows which person a new device is meant to join,
as when the person signed in to an account, MUST give the joiner that
person ID, so that a list member of another person who approves the
request by mistake adds the device to no list.

### 3.2 The approver

```text
on a Request:
  1. The message and its body read.                                   else that class
  2. check_expiry(expires_at, wall clock, admission_code_lifetime,
     admission_code_skew) (overview.md).                              else that class
  3. request has not been answered.                                   else Replayed
  4. ctx is what this approver is doing.                              else Malformed
  5. eph_J passes crypto.md's X-Wing key check.                       else InvalidKey
  6. Draw nonce_I and a fresh X-Wing key pair, now. Remember request
     as answered until expires_at + 60. Send the Response.

on the Reveal (one per request; after any failure the request ends):
  7. The wall clock is known and not past expires_at.                 else Expired
  8. The body opens and reads.                                        else Decrypt / Malformed
  9. Rebuild J_fields, a device's joiner the device ID of its
     revealed keys; the commitment matches.                           else CommitmentMismatch
 10. The offer suits the joiner's type.                               else Malformed
 11. A device: its three public keys pass crypto.md's checks.        else InvalidKey
 12. A device, ctx 0x01: possession verifies.                         else BadPossession
 13. Show display_J and the code; the person confirms that the
     joiner shows the same code.                                      else Cancel; Mismatch
 14. A person: wait for the List (section 3.5).
 15. Still not past expires_at: sign the grant (ctx 0x02, the offer's
     fields, via = code) or the add (ctx 0x01), and send the Result. else Expired
```

A second Reveal for a request, or a Reveal for a request that has ended, is
ignored.

**While the person compares.** From the moment it shows the code (J at
section 3.1, step 6; I at step 13) until its person answers, each side
keeps reading the exchange's messages, and stops at a Cancel of the
request from the other side: it stops asking its person, sends nothing
more, and ends the exchange. I ends it with `Mismatch`, since J sends a
Cancel once the code is shown only when its person says the codes differ
(section 3.1, step 7). J ends it with `Cancelled`, since I's Cancel has
causes J cannot tell apart: I's person's no, I's application withdrawing,
or a refusal before step 15. A message of another request is ignored,
there and at every later step. Any other message is kept for the step
that takes it: J keeps a Result, and the Welcomes that follow it (section
3.4), that come before its person answers, and acts on them only once the
person confirms; I keeps a person joiner's List for step 14, and ignores
a second Reveal. A kept message that does not read is refused with its
class by the step that takes it. A side MAY bound what it keeps unread,
and read no further until its person answers: after its Result, I sends
no Cancel, so a J that stops there misses none.

Once its person has confirmed, I looks once more for a Cancel, as the
last thing before it signs at step 15, under the view it signs in: an I
that has received one signs nothing, and ends with `Mismatch`.

Over a nearby connection, each side reads the stream as frames arrive.
The connection closing ends the exchange, with the connection's failure,
at any time until the person answers and at I's last look, and so does a
frame the transport refuses ([transport.md](transport.md), 3.1), which
closes the connection; the other side finishing its stream ends nothing.
Through an exchange mailbox, each side polls it no more often than
section 3.6 allows, and a poll under way never holds up the person's
answer. Polling ends when `expires_at` passes, and the exchange with it,
with `Expired`, even while the person compares; nothing is signed. I's
last look is a poll of its own: an I whose last poll fails signs nothing,
sends a Cancel, and ends with that poll's failure.

A side that sends a Cancel on a nearby connection waits until the other
closes the connection, or for a few seconds at most, before it closes it,
so that the Cancel is not lost with the connection: the other side
finishing its stream is not that close. A side that reads the other's
Cancel closes the connection. Section 4, "A Cancel in flight", says what
the rule leaves open, and who can send a Cancel.

**A Cancel after the Result.** J's Cancel can reach I after I has signed
at step 15 and sent the Result. I reads it there on a nearby connection,
where it reads on until J closes the connection (section 3.7), and
through an exchange mailbox when the peer refuses the Result as
`cancelled` (section 3.6, step 9). On a nearby connection the Cancel can
also reach I after I has signed at step 15 and before I sends the Result,
and J, which waits only a few seconds after its Cancel, can close the
connection before I sends it: an I that has read such a Cancel sends no
Result, and ends the exchange as for a Cancel after the Result, not with
the connection's close. For a device joiner of a space, I then signs a roster event that removes the device, but only when the device's
state in force is still the one that step 15's grant gives, and I's log
shows that the device took nothing of that grant: steps 3 and 5 of "A
device in the roster already", below, with that grant as the earlier one.
I decides against the view it signs the removal in. With the removal
signed, I ends with `Mismatch`, as for a Cancel before step 15. Otherwise
the grant stands, and I ends with `AlreadyMember`: the device is in the
roster, and an administrator who finds that it holds nothing of the space
removes it. This rule never removes a person joiner, which it does not
cover, nor a device granted at `administer`, which step 3 refuses: such a
grant stands, and I ends with `AlreadyMember`. A person joiner sends its List only once its person has
confirmed (section 3.5), so a Cancel after its Result is not its own
(section 4, "Who can send a Cancel"). With ctx `0x01`, I signs nothing
more: a `revoke` would keep the device's keys out of the person's list
for good ([identity.md](identity.md), `AlreadyListed`), so the `add`
stands, and I ends with `AlreadyListed`: the device is on the person's
list though its person did not confirm, and holds nothing of the person;
a device of the person revokes it, and it joins the person again only
with new device keys. `Mismatch` stays for an exchange that leaves
nothing I signed in force.

**The deadline after I signs.** On a nearby connection
`pairing_deadline` can pass after I signed at step 15: for a space, whose
whole exchange it bounds, while I hands the space over or waits for J's
close; for a person's new device, while I waits for J's close after its
stream ends (section 3.4). I then closes the connection and ends as when
a Cancel after the Result leaves what it signed standing, with no removal,
since J may be taking it: `AlreadyMember`, the grant standing, which a
later exchange with the same device repairs when I's log shows it took
nothing ("A device in the roster already", below); `AlreadyListed`, the
`add` standing. A deadline that passes before I signs ends the exchange
with `Timeout`, and nothing is signed.

After `CommitmentMismatch` or `Mismatch`, the approver SHOULD tell the
person that the exchange may have been tampered with, and MUST NOT offer
to retry it.

**A device in the roster already.** A device joiner can hold a grant of
the space that it never took, as when an earlier exchange's approver
signed it and the joiner's person then answered no (section 4, "A Cancel
in flight"), or the joiner stopped before it read the Result. The roster
refuses a second grant of it
(`AlreadyMember`, [roster.md](roster.md), 3.6 Authority at the place),
and the earlier grant's event cannot be this exchange's Result: the
Response's heads hold that event or events that follow it, so they are
not in its past (section 3.3, step 3). Such a device is admitted again by
an administrator, who removes it from the space and grants it once more
(section 3.10). I does so itself, at step 15, only where its own log
shows that the device took nothing of a grant like the offer. For a
device joiner, I checks, in order, at its current view:

```text
1. The device is not I itself.                                       else SelfGrant
2. The roster grants the device directly. If it does not, I signs
   the grant of step 15, and the checks end here.
3. The device's state in force is the one a single grant of it
   gives: that grant is its only grant in force, the state's event
   is that grant (no change of it follows), and the state's
   seniority is that grant's own, which an entry of a checkpoint
   record never is (roster.md, 3.15.5); that grant's via is code,
   and its level is below administer.                                else AlreadyMember
4. The offer gives what that grant gives: the same level, history,
   capabilities, label and kind, member or guest. A guest's session,
   and the expires_at that comes with it, may differ.               else AlreadyMember
5. The device took nothing of that grant, as I's log shows.          else AlreadyMember
6. Remove, then grant.
```

At each refusal I sends Cancel and signs nothing. Setup has no Cancel:
the administrator decides before it sends the Offer (section 3.8). A
level or a kind is changed by a roster change ([roster.md](roster.md),
2.3 Changes), never by an exchange. Steps 1 to 4 read only the roster
state and the offer; step 5 reads I's log.

I's log **shows that the device took nothing** of the grant `g` only
when all of these hold, with `h` the height of `g` in I's log:

- I holds `g` placed, and its replica of the space is not partial
  ([units.md](units.md), 3.15 Partial replicas);
- it holds no event the device signed that it has not placed and whose
  height it does not know (pending, waiting, or witnessed), and no stub of
  one above `h`;
- the device's placed events above `h` are at most 64, each accepted in
  full ([events.md](events.md), "Accepted in full, and what is cited");
- a walk down the parents of those events never meets `g`. The walk
  follows each placed parent above `h`. A parent I does not hold placed,
  a stub or a dropped event ([roster.md](roster.md), 3.15.6 Forgetting,
  and starting from a checkpoint), ends it there: one whose height I does
  not know, or knows to be above `h`, leaves what lies before it unknown,
  and nothing is shown.

An event at or below `h` cannot have `g` in its past, so the device's
events there, from an earlier membership, are not looked at, and a device
with no placed event above `h` shows it. Anything else leaves it
unshown, and I refuses: a device that has acted in the space keeps its
grant, since a removal would refuse what it signed concurrently with it.
I decides against the view it signs the removal in: if that view changed
since it decided, it decides again.

So I admits a device again, in any state of its replica that is not
partial, whether or not it has forgotten history or started from a
checkpoint, when the device's one grant in force is an event I holds
placed and the device has no event I holds above that grant, or has
events there whose past I holds down to the grant's height, or to cuts
whose heights it knows to be at or below it. It refuses when a checkpoint
record stands for the grant (step 3): the grant was made before the
checkpoint in effect, and nothing after it shows what the device took
before it. It refuses, too, when I holds an unplaced event of the device,
more than 64 of its events above the grant, or one of them not accepted
in full, or when the walk meets a cut above the grant's height or of
unknown height, as a dropped event whose height I did not keep.

To **remove, then grant**, I signs a roster event that removes the
device, which rotates as any removal does ([keys.md](keys.md)), then the
grant of step 15 in a roster event that has the removal in its past, and
sends the Result naming the grant. The joiner checks it as section 3.3
says, and ends where a first admission would have left it: the welcome
names the grant and its wrap, and, from now on, the snapshot that follows
it. The removal takes away the earlier grant, and the grant gives the
offer the person confirmed, which is what the earlier one gave; for a
guest, under the offer's session. Section 4, "No proof of possession for
a space", says what this leaves open.

### 3.3 Accepting a grant

The joiner opens its wrap as the welcome says, derives the body key, opens
the admitting event, and checks, in order:

```text
1. Its author is the Response's approver.                             else WrongApprover
2. Its log is the Response's log.                                     else WrongSpace
3. Every head of the Response is in its past.                         else NotFollowing
4. It holds exactly one grant of the joiner: the person ID, or the
   device's device ID.                                                else WrongMember
5. That grant's level, capabilities, label, history, session,
   replaces and expires_at are the offer's, and via is code.          else OfferMismatch
6. A replaces grant comes with the removal of that person, and an
   offer from now on comes in a rotation that breaks.                 else OfferMismatch
7. The welcome's key 10 agrees with the descriptor of the space's
   genesis (section 2.10).                                            else MarkMismatch
8. Its own resolution of the space finds the event valid.             else the event's verdict
```

Until steps 7 and 8 can run, the grant is held, never relied on. A joiner that
refuses a grant tells its person and keeps nothing of the space. So the
code pins the newcomer's view: a relay cannot hand it another space, or an
older roster.

### 3.4 A person's new device

J is the new device, and I a list member of the person; `log` is the
person ID and `heads` the list's heads at I. A J that expects a person
refuses a Response for another one before it reveals (section 3.1, step
5). After the comparison, I signs
an `add` of a device naming J's device ID and three public keys (Ed25519,
X-Wing and ML-DSA-65) with J's possession proof, and sends the Result. J
checks, in order:

```text
1. The Result reads.                                                  else Malformed
2. Exactly one event is the list's first, and its ID is the log.      else WrongPerson
3. The events place.                                                  else Malformed
4. Exactly one add names J's device ID.                               else WrongMember
5. Its author is the approver.                                        else WrongApprover
6. Every head of the Response is in its past.                         else NotFollowing
7. The merged list holds it valid.                                    else NotInList
```

An `add` that names J's device ID with other keys fails identity.md's
check alone (`NotCommitted`), so step 7 refuses it.

J then reaches the person's spaces as each person grant covers it. I
publishes the new list events into each space it writes in, as list units
([units.md](units.md)), and sends J a welcome for each. J refuses a
welcome whose key 10 disagrees with the descriptor of its space's genesis
(section 2.10, `MarkMismatch`) once it holds that genesis, before it
relies on its own resolution of the space, on either route.

**Over a direct connection.** Two devices that share no always-on peer,
such as two applications on one machine or two machines on a local
network, run the exchange over a nearby connection
([transport.md](transport.md)) and nothing else. I listens; J dials and
writes first; `channel` is the connection's; each message travels in a
`Pairing` frame. While its person compares the codes, each side keeps
reading, and stops at the other's Cancel: an approver that receives one
before it signs the `add` signs nothing (section 3.2, "While the person
compares").

After the Result, I hands J the person's spaces on the same connection.
For each space whose delivery reaches J, in turn, those whose welcome
carries key 10 last (section 2.10): a J that reads welcome keys 1 to 9
only refuses the first of those, and its exchange ends there, so the
welcomes of every other space reach it first. For each, I sends:

1. a Welcome message, whose body is the welcome (section 2.10) naming that
   delivery and J's wrap in it, with no peer hints and no snapshot, in a
   `Pairing` frame whose key 2 is I's member ticket;
2. that space's events, as [units.md](units.md)'s messages in `Sync`
   frames on an object stream it opens with `Open {1: 2, 2: space}` and
   finishes.

I then finishes its side of the nearby stream, and deposits no welcome in
any mailbox. It reads on until J closes the connection, or for
`pairing_deadline` ([transport.md](transport.md)) after it finished its
stream, at which it closes the connection; a Cancel J sends meanwhile,
whose person answered no once the Result was on its way, ends the
exchange as section 3.2, "A Cancel after the Result", says. J ignores a
Welcome before it has accepted the Result, or for a space an earlier
Welcome named, and checks each other one, in order:

```text
1. The message reads, its request is the exchange's, and its body opens
   and reads.                                                         else that class
2. Its approver is the Response's approver.                           else WrongApprover
3. J's own resolution of the space, from the events on its object
   stream, finds the delivery valid and the person's grant reaching
   J.                                                                 else the event's verdict
```

Once the nearby stream ends, J closes the connection and dials the member
ticket for the spaces it accepted. Nothing but the delivery and the roster
admits it: a Welcome only says where to look (section 3.10).

On this route `pairing_deadline` bounds I's waits, not its own work: from
J's dial until I's person answers, past which I closes the connection
and signs nothing, and the wait for J's close after I's stream ends
(section 3.2, "The deadline after I signs"). The
`add`, and the hand-over of the person's spaces, which can be long for a
person with large spaces, run to their end: a deadline there would leave
the `add` signed and the spaces only partly handed over.

Where both devices run on one machine, the two applications MAY compare
the codes between themselves, over a local channel that authenticates
both, in place of the person's eyes, once the person has consented to the
admission (section 4).

### 3.5 A person that joins a space

A person joiner sends its List only once its person has confirmed that the
codes match, so a relay that substituted keys, or an approver the person
did not mean, never receives the list. After its own person's
confirmation, the approver checks, in order:

```text
1. The List reads.                                                    else Malformed
2. The first event's ID is the person ID, and every event passes
   identity.md's checks.                                              else BadList
3. The heads of the events received equal the committed list heads.  else ListMismatch
4. The merged list holds at least one active device or passkey
   member.                                                            else BadList
```

The approver then grants the person, with the list heads in the grant's
refs; wraps for the list's devices in the admitting event; publishes the
list as list units; and sends the Result to J and welcomes to the person's
other devices.

### 3.6 Exchange mailboxes

An exchange travels through [transport.md](transport.md)'s exchange
mailbox, named by `request`, on any always-on peer, with no account and no
credential. A Request opens it; whoever knows the request ID may put the
exchange's later messages and read them. A peer checks each put, in order;
clients rely on none of it:

```text
a Request:
  1. The message reads.                                               else that class
  2. No exchange mailbox has this request ID.                         else MailboxInUse
  3. Its body reads, and check_expiry passes on the peer's wall
     clock.                                                           else that class
  4. Its source has opened fewer than 10 exchange mailboxes in the
     last minute, and holds fewer than 128 open.                      else RateLimited
  5. The peer holds fewer than 65,536 exchange mailboxes, and under
     256 MiB in all.                                                  else MailboxFull
any other message:
  6. The message reads, and its type is 2 to 6.                       else that class / Malformed
  7. The exchange mailbox exists.                                     else UnknownMailbox
  8. The peer's wall clock is not past expires_at.                    else Expired
  9. It is not cancelled.                                             else Cancelled
 10. A Cancel marks it cancelled.
 11. It holds no message of this type.                                else Duplicate
 12. A Response follows the Request; a Reveal the Response; a List
     and a Result the Reveal.                                         else OutOfOrder
```

A peer keeps exchange mailboxes in memory only, and drops each after
`exchange_mailbox_lifetime`; a restart ends them all. A peer MAY lower any
limit. A Join, Hello, Offer or Welcome never goes to an exchange mailbox.

The approver fetches the Request from the location a QR code names
(section 2.8), or at another address of the same peer that its application
gives, as when the joiner reaches that peer through an origin the approver
cannot reach, and requires its commitment to equal the QR code's. An
approver can also open the exchange itself, by a prompt that names a
request ID (section 3.9); each side refuses an ID it has used.

**Without a nearby connection.** A party that cannot take part in nearby
pairing, such as a browser ([transport.md](transport.md), "The server
binding"), runs the whole exchange, as joiner or approver, through an
exchange mailbox at a peer it reaches over the server binding, with
`channel` empty:

- It deposits each message with that binding's `POST` of kind 1, and
  collects with its `GET` of kind 1, giving as `after` the last item ID it
  has collected. The peer pushes nothing, so a party polls until the
  exchange ends or `expires_at` passes, and SHOULD NOT poll more often
  than once a second. It polls on while its person compares the codes, and
  an approver polls once more after its person confirms, before it signs
  (section 3.2, "While the person compares"). A party whose person still
  compares when `expires_at` passes ends the exchange with `Expired`, and
  signs nothing. On a device-to-peer connection, `MailboxPut` and
  `MailboxGet` of kind 1 serve the same.
- Each side reads every message of the mailbox, its own included, and acts
  on each message of the other side once.
- A joiner names, as its QR code's `location`, the origin of that peer's
  server binding, such as `https://peer.example.org`. A joiner whose
  approver may be such a party names a location of this kind, never a
  nearby endpoint alone.
- For a person's new device (section 3.4), the approver deposits each
  welcome it sends J in J's device mailbox at that peer, beside any other
  route, and J collects it there.

### 3.7 Nearby pairing

The host announces itself nearby and the newcomer connects
([transport.md](transport.md)); both take `channel` from the connection.
They run the exchange in pairing frames, the newcomer as J. Each side
reads the stream while its person compares the codes, and stops at the
other's Cancel (section 3.2, "While the person compares"). On a match the
host signs the admission and sends the Result, the newcomer's snapshot and
a member ticket, and reads on until the newcomer closes the connection or
`pairing_deadline` passes. The newcomer checks the grant (section 3.3),
closes the connection, and dials the ticket through the member handshake.
Nothing on the nearby connection admits it to anything by itself. A
person's new device pairs the same way, with ctx `0x01`, and receives the
person's spaces after the Result (section 3.4, "Over a direct
connection").

### 3.8 Setup

A device with no display is provisioned by a setup code; a device with any
display uses the admission code. At first start and after every reset, the
device makes its three key pairs, a 16-byte setup secret, a request ID and
an ephemeral X-Wing key pair, prints or shows the setup code, and announces itself nearby. The
administrator scans the code, connects, and receives the Hello on the
nearby connection.

The administrator checks, in order:

```text
1. The text reads (section 2.9).                                      else that class
2. The Hello reads, and the device ID of its keys is the scanned
   one.                                                               else SetupMismatch
3. Its keys pass crypto.md's checks.                                  else InvalidKey
4. Decide as section 3.2, "A device in the roster already", says
   (else close). Send the Offer. Then sign a device grant with the
   offer's fields and via = code, and send the Result.
```

The device checks, in order:

```text
1. It is not provisioned, and not bound to another Offer.             else Provisioned
2. The Offer opens and reads; its request is this device's.           else Decrypt / Malformed
3. The offer suits a device joiner.                                   else Malformed
4. mac verifies, in constant time, over this connection's channel.    else BadMac
5. Bind to this Offer: refuse every other until reset.
6. On the Result: section 3.3, with the Offer in place of the
   Response. A match provisions the device; it forgets the setup
   secret and stops announcing.
```

At step 4, before it sends the Offer, the administrator decides about a
device the roster grants already as section 3.2, "A device in the roster
already", says, and signs as it says. Setup has no Cancel: a refusal
sends nothing, and the administrator closes the connection; the device,
bound to no Offer, waits for the next administrator. The administrator
decides again when it signs; should its view have changed since so that
it refuses then, the device is bound to the Offer and waits for a reset.

There is no commitment and no code: the scanned device ID authenticates
the device's keys, and the MAC the administrator and this connection.
`expires_at` is 0 because a headless device may have no clock. An Offer
whose MAC fails changes nothing, and the device MAY slow down repeated
failures. A reset makes new keys, a new secret and a new code.

### 3.9 Lookups

An administrator MAY grant a person found through an account lookup
([identity.md](identity.md)) with no code, `via` = `lookup`; applications
show the member as **unverified**. A client interface that grants a person
by an account subject MUST take the code path unless its caller asks for a
lookup grant by name. A member that later compares a code with the person
records the result on its own device only; a mismatch offers removal.

A lookup finds a person ID, not its devices. So:

1. **Prompt.** The administrator's device leaves a signed prompt in the
   person's mailbox at the account's server
   ([transport.md](transport.md)).
2. **Answer.** The person's device checks, in order: both maps read (else
   `Malformed`); key 1 is 1 (else `UnsupportedVersion`). Then:
   - **A co-member.** If a space this device holds grants both the person
     and the approver's device ID, the device takes the approver's
     Ed25519 and ML-DSA-65 keys, which with the prompt's X-Wing key give
     that device ID ([crypto.md](crypto.md), "A device's keys"; else
     `NotCommitted`), from that space's records or any other source. The
     signature verifies under them (else `BadSignature`). It shows
     "<display_I>, a member of
     <space>, asks to add you; unverified", and on consent sends a Join to
     the approver device's mailbox. A co-member already reads the person's
     list, so the Join tells it nothing new.
   - **Anyone else.** No Join. On consent, the device opens the code
     exchange instead, with the prompt's reference as the request ID, so
     its list goes out only after a matched code (section 3.5).
3. **Grant.** The approver checks the Join's list as section 3.5, steps 1,
   2 and 4, with the person ID the lookup returned; grants the person with
   `via` = `lookup` and the list's heads in the refs; wraps for the list's
   devices; publishes the list; and sends each device a sealed welcome.

When both sides run the exchange and compare the code, the grant is `via` =
`code`.

### 3.10 Welcomes

A newcomer cannot fetch before it holds a key, so the device that signs
its admission (for a person's new device, the approver, per space) sends it
a welcome: as the Result of a code or setup exchange, as a Welcome message
on a direct connection (section 3.4), and otherwise sealed to the device's
mailbox: deposited at a peer that serves the space once the peer holds the
admitting event, or over a member connection with the device
([transport.md](transport.md), "Mailboxes"), or over a nearby connection. A
grant of a person admits each device its list vouches for, so its signer
welcomes each of them but itself, and a space created for a person reaches
the person's other devices with no peer. The newcomer opens the
wrap with the welcome's key names, derives the read credential, fetches the
log, finds the event, and checks that it holds exactly this wrap. A welcome
handed over a member connection by its approver is fetched from there: the
newcomer attaches the space on that connection with the state the wrap
holds, and, when the welcome names peers and lacks key 10, presents that
state to peers too, as for a welcome collected from a peer. A device takes a welcome over a member connection only from the
welcome's approver, so the device that signed the admission, or a later
delivery, is the one that hands it over; no other member carries it.
Nothing in a welcome is trusted: the event and the roster decide.
An application MAY also carry a welcome by a route of its own, such as a
message to its person; the welcome's checks are the same however it
arrives.

**A welcome that waits.** The signer keeps each welcome it means to hand
over a member connection or deposit at a peer in a list of **waiting
welcomes**, at rest in its own store, as a `welcome` record in the space's
log ([at-rest.md](at-rest.md), "Tables"). An entry holds the newcomer's
device ID, the space, the **event the entry waits on**, the sealed welcome,
the `T` of the signer's timeline at which it kept the entry
([overview.md](overview.md), "The local timeline"), and the peers the
signer has deposited the welcome at, each with the `T` of its latest
deposit there and the number of deposits it has made there. The event the
entry waits on is the event the welcome names, or, for a welcome that
answers a welcome request (section 3.14), the `frasil:body-keys` unit that
publishes its snapshot (section 3.11), which the signer writes after that
event, so that a deposit waits for the snapshot as well. The welcome is
sealed to the newcomer's X-Wing key before it is kept, so the signer's
store holds it only in the form a peer holds it: the signer cannot open it
again, and nothing in it is readable without the newcomer's keys. A signer
keeps the entry of a grant it signs in the same commit as the grant's
event, and starts each run from the entries its store holds, so a waiting
welcome survives a restart, and its hand-over and its deposits resume
with no other trigger. In a space the signer keeps in memory only
([at-rest.md](at-rest.md), "A memory-only log"), the entry and its
deposits are kept in memory only, and a restart loses them. One of these
ends an entry, and the signer then deletes its record:

- the space's log, in the signer's own view, holds an event the
  newcomer's device signed, accepted in full ([events.md](events.md),
  "Accepted in full, and what is cited"), that has the event the entry
  waits on in its past: the newcomer holds that event, and with it the
  event the welcome names and the wrap in it, so it needs the welcome no
  longer. An event the device signed before the
  grant, or concurrently with it, does not have the grant in its past and
  ends nothing, so the welcome of a grant to a device the space already
  reached under another grant or level waits on. The signer checks this
  before each deposit, a further attempt of a deposit it keeps to go
  again included, and then drops the deposits of that welcome it keeps;
  it SHOULD also check it for every waiting welcome from time to time, so
  that an entry it deposits no more does not keep its place under the
  bound until its age. It need not check it before a hand-over over a
  member connection, which takes no room in a mailbox: a newcomer that
  holds the space already refuses the hand-over with nothing followed or
  fetched (section 3.10, "Taking a welcome"). An attach of the space that
  the newcomer makes on a member connection ends nothing, since it may
  be only the check of the welcome, which can still fail or be cut
  short. Since each event of a device's chain names the one
  before it as `prev` ([events.md](events.md), "Chains and evidence of a
  fork"), the signer MAY look at one event of the newcomer's chain only:
  the newest event accepted in full that `prev` leads to, in at most 64
  steps, from the chain's latest event in its view, the one with the
  greatest `seq`. It MAY then judge that event once, and again only once
  it changes, or, in a log that holds a stub or a witness
  ([units.md](units.md), "Partial replicas"), or an event it dropped
  ([roster.md](roster.md), "Forgetting, and starting from a
  checkpoint"), where a walk of an event's past stops at what the log
  does not hold, once that log changes;
- the space's roster, in the signer's current view, no longer reaches the
  newcomer, as after its removal: the signer checks this before each
  hand-over and each deposit, a further attempt of a deposit it keeps to
  go again included, and then hands nothing over, deposits nothing, and
  drops the deposits of that welcome it keeps;
- the signer keeps at most 4,096 waiting welcomes, and a newer one passes
  the oldest, first by the `T` at which each was kept;
- `welcome_retention` ([overview.md](overview.md), "Every timer") has
  passed on the signer's timeline since it kept the entry, the most a peer
  keeps a mailbox item (`mailbox_retention`). A copy deposited late in that
  time can stay in a peer's mailbox after the entry ends, until that
  peer's retention for it passes; the newcomer's checks decide what it is
  worth, as for any welcome.

While it waits, the signer also deposits the welcome in the newcomer's
device mailbox at each peer it is connected to, once that peer holds the
event the entry waits on, and records the peer and the `T` of the deposit
in the entry, in the commit that keeps the deposit
([transport.md](transport.md), "A sender keeps what was refused"). A peer
keeps the item for a while only: `uncollected_retention`, 72 hours by
default, while the newcomer has not collected its mailbox at that peer,
and `mailbox_retention` once it has (transport.md, "Claimed device
mailboxes"). So the signer deposits the welcome at a peer again once
`welcome_redeposit` ([overview.md](overview.md), "Every timer") has
passed since its latest deposit there, at most three times: it makes at
most four deposits of a welcome at one peer, the first and three
repeats, and after the fourth it deposits that welcome at that peer no
more, while the entry lasts on until one of the conditions above ends it.
It records the new `T` and the count of deposits there with each one;
while a deposit it keeps to go again at that peer still holds the same
welcome, it waits for that one instead. The newcomer keeps one welcome
per space, so a second copy is nothing new (transport.md, "A sender
keeps what was refused"). A restart neither deposits at a recorded peer
again before `welcome_redeposit` has passed nor counts its deposits there
again. A deposit the peer refused for good (any reason but `busy` or
`rate_limited`, such as `unsupported`) counts as one of the four, and
the peer stays recorded with it. A record names at most 64 peers, and the
signer deposits a welcome at those only: once its record names 64, it
deposits that welcome at no other peer. A peer whose origin is longer
than 512 bytes, which a `deposit` record cannot name
([at-rest.md](at-rest.md), "Tables"), is deposited at never.

This leaves gaps the signer cannot close. A peer keeps the welcome for a
while only: with four deposits `welcome_redeposit` apart and the default
`uncollected_retention` of 72 hours, a newcomer that never collects its
mailbox at a peer can find the welcome there for about 9 days after the
first deposit, and after that only a member connection with the signer,
or a later first deposit at another peer, delivers it; a peer whose
operator keeps an item for less than `welcome_redeposit` (an
`uncollected_retention` or a `mailbox_retention` under 48 hours) can drop
it between deposits. A mailbox at its bound of 64 items or 4 MiB
(transport.md, "Mailboxes") evicts its oldest items, a welcome's copies
among them, and each of the at most four copies a peer receives counts
against that bound until the peer's retention for it passes. A peer the
signer is not connected to receives nothing until the two are connected
again. And a newcomer that takes the space up and then signs no event in
the space, as a device that only reads may never do, gives the signer no
sign that it holds the space: for it, only the count of four bounds the
copies at each peer, the signer hands the welcome over again on each
member connection between the two, and the entry lasts until
`welcome_retention` or the bound passes it. A signer that looks at one
event of the newcomer's chain only, as it MAY, misses in the same way an
event that `prev` does not lead to from the chain's latest: one on another
branch of a chain that forked, one of a chain the device started again
below its latest `seq`, and one more than 64 steps behind events of the
chain the signer has not accepted in full. A signer whose log no longer
holds the event the entry waits on, as one that dropped it when it forgot
the past of its kept checkpoint ([roster.md](roster.md), "Forgetting,
and starting from a checkpoint"), finds it in the past of no event, so
that entry does not end by the newcomer acting, only by the other
conditions above.

A space the signer forgets, or drops for its erasure, takes its waiting
welcomes with its log ([at-rest.md](at-rest.md), "Forgetting a log, and
re-keying").

A welcome that no longer waits is not made again: no member signs another
delivery to replace one. A newcomer whose welcome ended before it took the
space up, past the bound or the age, or with the signer's store, is
admitted again by an administrator, who removes it from the space and
grants it once more.

**Taking a welcome.** A welcome is sealed, not signed: any device that
knows a device's public keys can make one that names itself as approver.
A peer does not authenticate who deposits in a device mailbox, and over a
member connection the other device can name itself approver of any
welcome. So a device that receives a welcome from its device mailbox at a
peer, or over a member connection, with no exchange that named the
approver, follows the welcome's space only to check it, fetches the
space, and keeps it only once its own resolution finds, in order:

```text
1. The event is a space event of the welcome's space, valid.          else that verdict
2. The welcome's key 10 agrees with the descriptor of the space's
   genesis (section 2.10).                                            else MarkMismatch
3. Its author is the welcome's approver, which administered the
   space at the event's place.                                        else WrongApprover
4. The event's delivery holds exactly the welcome's wrap.             else Malformed
5. The roster grants the newcomer: directly, or through a person
   whose list holds it.                                               else WrongMember
6. The space is not on the device's forgotten list (below), or a
   grant of step 5 is not among those its entry names.                else Forgotten
```

The device forgets a space whose checks fail, or whose event has not
arrived and resolved by the time `welcome_check_deadline`
([overview.md](overview.md), "Every timer"), 60 seconds, has passed on
its timeline with nothing more of the space arriving, neither an event
placed nor a part of the snapshot the welcome names, or by the time
`welcome_check_limit`, 10 minutes, has passed on its timeline since it
followed the space, whatever arrived meanwhile, unless the space's
roster reaches the device all the same, as when a stale welcome names a delivery
that another grant has replaced; a space on its forgotten list it forgets
whatever its roster says, when any check fails. A space that stays though
its welcome failed a check, step 2's included, is one of the device's as
any: from the genesis on, its descriptor alone decides whether the device
presents it to a peer ([ext-unhosted-spaces.md](ext-unhosted-spaces.md),
section 3.2), never the welcome. Forgetting it leaves nothing of the welcome
behind: the replica, the state the wrap holds, what the device stored
of the space, and the logs along the grant path that the space's snapshot
carried while the check ran (below) go ([at-rest.md](at-rest.md),
"Forgetting a log, and re-keying"), and an attach of the space on the
member connection the welcome came over ends (`done`). The device lists
the snapshot carried stay, as any list the device learns: each is
verified from its first event and signed by its person
([identity.md](identity.md)). A space whose event takes longer than
`welcome_check_limit` to arrive and resolve, such as a large space on a
slow link, is not joined by a welcome: each time the welcome comes again,
its check starts from nothing, since the space was forgotten, and the
device joins such a space only by a route of its own. A welcome that fails ends nothing else:
the device judges no member connection, and no peer, by it, since an
honest welcome fails too, as when a removal crosses its hand-over. A
device takes no welcome for a space it holds, nor for one it is checking
a welcome for, nor for an ID whose log it keeps as another kind of log,
such as a person's device list ([at-rest.md](at-rest.md), "Tables",
`log`), nor over a member connection for a space an attach of that
connection carries or is offering.

Until a welcome's checks pass, the device follows its space only to
check it, and the space is not yet one of the device's: the device lists
it to the application nowhere, opens it for none, signs nothing in it,
delivers no key in it, writes no recovery entry for it, offers it on no
member connection but the one the welcome came over, answers an offer of
it on none, announces it on no local network and listens there for no
announcement of it ([transport.md](transport.md), "Member
announcements"), and presents it to peers only to fetch it from them: for
a welcome collected from a peer, and for one handed over a member
connection that names peers (key 8) and lacks key 10, which it fetches
from those peers as well as over that connection. It puts the space's `log` record as kind 3, a log
followed only for the check, in one commit as it follows the space, and
puts it again as kind 1, a space, in the commit that keeps it, or as
kind 4 in the commit that holds it ("A welcome held for the
application"; [at-rest.md](at-rest.md), "Tables", `log`). Each log along the grant
path that the space's snapshot carries ("The newcomer's snapshot") while
the check runs, and that the device did not hold, it follows under the
same check, by the same rules: its `log` record goes as kind 3 in a
commit of its own before anything else of it, the device lists it
nowhere and presents it to no peer, and it is kept with the space, in the
same commit, when the checks pass, and forgotten otherwise: with the
space, or alone when the space stays though its checks failed, since its
roster reaches the device all the same or the check restores it, for a
space that stays so vouches for nothing the welcome brought. A check that restores a space after
the device's erasure follows those logs as any snapshot's. A device that opens and
finds a log of kind 3 forgets it, as for a check that failed, and keeps
its space on the forgotten list (below) if it was there: a check a
restart cuts short ends nothing else, and the welcome comes again. A
device that closes settles no check from then on, so that a check of a
run that ended never acts on the store the device opens again: such a
check ends as one a restart cuts short. This holds only for a device that
closed: an application that opens a store again in the same process
closes the device that held it first, since a device it merely stopped
using goes on running its checks, which may then act on the store opened
again. Only the check that followed a
space settles it: a route of the device's own that takes the space up
while the check runs, such as an exchange's Result, a compared code, an
invite link, a space file, a recovery or a batch admission, ends that
check, drops what it followed and starts afresh, and the check's outcome
then changes nothing; a check that restores a space after the device's
erasure leaves the erasure's residue, which the route then uses. While
such a route is taking a space up, the device takes no welcome for it,
and the space leaves the forgotten list (below) once the route's step
that follows the space has passed its last part that can fail, not
before: a route that fails first leaves the list as it was, even when it
followed the space. A device that dropped a space for its own erasure takes a
welcome for that space from its device mailbox only, and only once it
has asked for one ([peers.md](peers.md), "A device's own erasure"), and
once it forgets the space at the end of that erasure it takes no welcome
for it until it next opens.

From its device mailbox, the device takes, for each space, the latest of
the welcomes in the mailbox that its forgotten list (below) does not
know, and collects the mailbox again from its start when it retries, so
that a welcome it collected before is not lost. It collects the mailbox
at one peer at a time, from collecting to taking the welcomes, and waits
on the checks it took apart from that, so that no check holds up a later
collection; a check it took settles however the collection ends, and
one that ends before its checks have settled, as when the application
stops waiting on it, settles each as one that timed out, so the device
forgets every space it was checking for that collection. A welcome whose
check timed out stays in the mailbox and is taken again when the device
next collects it: over a fresh connection to the peer, after a restart,
when the signer deposits it again, or when the application collects the
mailbox. When that welcome rests
on the grants the space was forgotten under, it takes the latest before
it of another event, and so on, so that an old copy deposited late does
not hide a new admission. Over a
member connection, it takes a welcome only from the welcome's approver
(above), and bounds what one connection costs it:

| What | Bound | Past it |
|---|---|---|
| Welcomes of one connection being checked at once, each from following its space to keeping or forgetting it, at most `welcome_check_limit` each | 8 | the next waits its turn |
| Welcomes of one connection waiting their turn, in the order they arrived | 4,096 | dropped |
| The sealed welcomes waiting on one connection | 16 MiB | dropped |
| Welcomes of one space on one connection, waiting or being checked | 1 | dropped |

A check that a connection started runs to its end after the connection
closes, and settles the space as it would have, so a space whose checks
fail is forgotten whatever became of the connection; a welcome still
waiting its turn then is dropped, and nothing of its space was followed.
A connection takes a welcome only while it has an attach number left for
its space, beyond the spaces it has yet to offer ([transport.md](transport.md),
at most 1,024 attaches per connection, half of them each side's); the
welcomes waiting then are dropped. So one connection takes fewer
welcomes than a signer can keep waiting (4,096), and one connection
whose waiting welcomes pass 16 MiB, more than 4 KiB a welcome on average,
which eight peer hints of 512 bytes can reach, drops the rest. A welcome
dropped, or whose check timed out, comes again over the next connection
between the two, since its signer keeps it waiting until the newcomer
signs in the space ("A welcome that waits"), or from the device mailbox.

A member of a space can learn whether another device holds that space by
handing it a welcome for it over a member connection: a device that
takes the welcome attaches the space on the connection, and one that
holds the space, is checking a welcome for it, or whose forgotten list
knows the welcome, does not. Any member can make such a welcome, since
it needs only the space's ID and the device's public keys. A welcome
deposited in the device's mailbox shows the same to the peer the device
collects it from, and to whoever that peer tells: a device that takes it
presents the space there to fetch it ([transport.md](transport.md), 3.12
What a peer learns of a device) until the check ends, and one that does
not take it presents nothing new.

**A welcome held for the application.** An application MAY ask its
device to **hold** the space of a welcome that nobody using the device
asked for, rather than keep it, and to keep it only once the application
says so. The policy is the device's own, and nothing changes on the wire.
It concerns only a welcome taken from the device mailbox or over a member
connection: a route of the device's own (above) takes no welcome to
check, and so is never held. Such a welcome is followed and checked as
above. When its outcome is to keep the space, a device whose policy holds
holds the space instead, unless one of these is true, in which case it
keeps it as above:

- the space is being restored after the device's erasure;
- the application **expects** the space: it named the space's ID before
  the welcome's checks passed, less than `welcome_retention`
  ([overview.md](overview.md), "Every timer") before on the device's
  timeline. The device keeps the expectation at rest, as an `expected`
  record ([at-rest.md](at-rest.md), "Tables"), until the space is kept by
  a welcome or followed by a route of the device's own, or until
  `welcome_retention` has passed since the application last named it,
  from when it expects nothing, and keeps at most 4,096, the oldest out
  first. Naming a space the device holds keeps it at once (below);
  naming one it keeps already expects nothing; naming a log held with a
  held space forgets that log alone (below), so that a welcome for it is
  taken; naming any other space takes it off the forgotten list (below);
- the **granter** is a device that the device's own person's list vouches
  for ([identity.md](identity.md)), as the device holds that list. The
  granter is the author of the grant by which the space's roster reaches
  the device: the most senior grant in force ([roster.md](roster.md), 3.2
  The roster at a place) of the device, or, when the roster does not
  grant the device directly, of its person. A person's devices that grant
  one another follow one another's spaces as if no policy held. A device
  removed from the person still counts as one of the person's at a device
  that has not received its removal yet.

The device holds the space as it held it while the check ran ("Until a
welcome's checks pass"), as no space of its own, with these differences:
it offers it on no member connection, and on the one the welcome came
over its attach of the space ends (`done`) once that attach took what the
other side offered, as below; it presents it to no peer, not even to
fetch it; it sends no `Ack` in it; and it fetches nothing more of it. In
the commit that would keep the space, it puts the space's `log` record as
kind 4, a space held for the application, and a `hold` record
([at-rest.md](at-rest.md), "Tables") with the `T` of its timeline at which
it held it and whether the space was on the forgotten list. The space's
entry on the forgotten list (below), if it has one, stays as it is, and
lists nothing while the space is held. Each log along the grant path
that the space's snapshot carried under the check is held with it, in
the same commit, its `hold` record naming the space. A held space
survives a restart as it is, whatever policy the device opens with next:
the policy decides only what arrives after it. One kept in memory only
([at-rest.md](at-rest.md), "A memory-only log") is held in memory only,
and a restart loses it.

A held space holds what arrived of it until its checks passed: for a
welcome taken from the device mailbox, what the device fetched from peers
until then; for one handed over a member connection, what the attach the
welcome came over took. That attach goes on taking what the other side
offers, as while the check ran, until the device holds every head the
other side last sent on it, or `welcome_check_deadline`
([overview.md](overview.md), "Every timer") has passed since the space was
held, and then ends; to the other side, the check had not ended until
then. So a held space holds at least the welcome's event and what it
depends on: its past for a grant with history, the newcomer's snapshot
and what follows it for one from now on. The content of objects the
check did not fetch, and anything signed after the attach ended, the
device fetches once the space is accepted, from the next member or peer
it syncs the space with.

A held space stays held until one of these ends it, and nothing else, no
time among them:

- The application **accepts** it. In one commit the device puts the `log`
  record of the space, and of each log held with it, again as kind 1 with
  the same log key, and deletes their `hold` records, and the space's
  `expected` record and its entry on the forgotten list, if it has them.
  The space is then
  one of the device's, as if its checks had just passed: listed, opened,
  offered on member connections and presented to peers by the rules of any
  space, its peer hints those of the welcome. Accepting needs no
  connection, no peer, and nothing more of the granter.
- The application **ignores** it. The device forgets it by its own choice,
  which puts it on the forgotten list (below) with the grants by which its
  roster reaches the device and the events its entry there remembered, if
  it had one, but those among the grants, and forgets each log held with
  it, which goes on no list. Nothing is sent. The same grant's welcome
  then costs no fetch, and a new grant's is followed, checked and held
  again.
- The application **declines** it ("A declined welcome", below). The
  device asks, by leave requests signed from the held space, to be removed
  from its members, and in the commit that keeps them puts the space on the
  forgotten list as ignoring does; then it forgets the space and each log
  held with it as ignoring does.
- Another device of the person declines it: the device takes that
  device's decline notice ("The person's other devices", below) and
  forgets the space as ignoring does, sending nothing, when the space's
  roster grants the device's own device member nothing and every grant in
  force of its person is one the notice names.
- A route of the device's own takes the space up. The held space is
  forgotten with what was held with it, as a check such a route ends is,
  and the route starts afresh.
- The device can no longer show it: by the device's own resolution, the
  space's roster no longer reaches the device or its person, as after the
  device's person changed. The device forgets it as a check that failed,
  with what was held with it, no later than when it next opens, lists
  what it holds, or counts its slots (below). Each held space is so one
  the application is shown and may answer.

A log held with a held space is no space of the application's. A route
of the device's own that takes such a log up, and a welcome the device
takes for it, forget it alone, as a check such a route ends forgets a log
a check carried, and the route or the welcome's check starts afresh; the
space stays held without it.

A held space syncs with no one, so the device learns nothing more of it,
its removal included, until it is accepted. The device holds at most 64
spaces, the logs held with them not counted, and each check under way
that may end held takes a slot as well: one for a welcome the device took
while its policy held, for a space it did not expect, whose approver its
own person's list did not vouch for. With every slot taken, a device whose
policy holds takes no welcome that may end held. It follows nothing and
fetches nothing for such a welcome, which stays in the device mailbox, or
waiting at its signer ("A welcome that waits"), and comes again. A welcome
whose checks pass while 64 are held, and whose space they would hold, is
forgotten as one whose check failed, and every welcome of that space then
counts as one that may end held, its approver whatever it is, until a held
space is answered or forgotten. Nothing held is ever let go to make room.

To a peer and to the welcome's signer, a held space is one whose check
has not ended, or whose check failed: the device has signed nothing in
it, acknowledges nothing of it, presents it nowhere, dials no member for
it, and takes its welcome no more when it comes again, since it takes no
welcome for a space it holds; an ignored space is one on the forgotten
list, which knows the welcome. Neither sends anything a device whose
policy keeps every welcome would not send. A declined space sends what a
member that leaves by request sends, and while its decline is pending the
device collects its device mailbox at the peers its welcome named, and
nothing else.

**A declined welcome.** Declining answers a held space a third way: the
device asks to be removed from the space's members, and forgets the space
as ignoring does. From the held space, by its roster as the device holds
it, the device signs a leave request (section 2.13) for each member by
which the roster reaches it, its own device member and its person, each
that the roster holds, naming that member's grants in force, as a member
that leaves by request does (section 3.17). A device the roster holds at
`administer` declines so too: it signs nothing in a space it holds, so it
cannot lower itself there, and a device given a space at `administer`
can still decline it. These are ordinary leave requests, and an administering
device acts on them, and answers them, as on any ("The answer"): nothing
in them, in their items or in how they are sent says that they decline a
welcome, but for one whose member is a device at `administer`, which no
member that leaves sends, since such a device leaves by lowering itself
(section 4, "A decline looks like any leave, but for an administering
device's"). Step 8 of section 3.17
holds such a request for an administering device whose rank is at least
the member's. Until it is removed, such a device is still an
administering device of the space to the others: their leavers seal
requests to it, which it drops, since it does not hold the space, and
with no other administering device of at least its rank nothing removes
it, and its decline ends unconfirmed.

The device seals each request to each administering device of the roster
other than itself whose keys it holds, one item for each ("How the leaver
sends"). When there are more than 64 such devices, it seals to 64 of
them: first those that step 8 of section 3.17 lets remove each member its
requests name, then those that it lets remove one of them, then the
rest, each group by device ID, ascending; with 64 or fewer, it seals to
the devices a member that leaves by request seals to. In a space whose
genesis does not mark it unhosted
([ext-unhosted-spaces.md](ext-unhosted-spaces.md)), it keeps a deposit of
each item at each peer its `peers` record names, which holds the
welcome's peer hints ([at-rest.md](at-rest.md), "Tables"). It sends
nothing on the ephemeral channel: the held space is attached nowhere.

In one commit ([at-rest.md](at-rest.md), 3.3 Committing) the device keeps
the decline as a `declined` record of the space ([at-rest.md](at-rest.md),
"Tables"): the requests' IDs, the member each names, the grants they name,
the items of each, the keys of the devices they are sealed to, the peers
it keeps deposits at, and the `T` of its timeline at which it declined;
those deposits; and the space's entry on the forgotten list, put as
ignoring puts it. It then forgets the space and each log held with it, as
ignoring does. A device that opens with a log of kind 4 whose space has a
pending `declined` record, which it held no later than it declined (its
`hold` record's `T` is not after the `declined` record's), and in whose
roster each member by which the roster reaches the device has no grant in
force that the record does not name, found as the decline finds them,
forgets that log as the decline would have, so a restart between the two
finishes the decline. That is the hold the decline was made from, and no
other: a device that holds a space while a decline of it is pending puts
in its `hold` record a `T` after the `declined` record's, even when its
timeline reads the same second; and a space held after it declined, as
when its application took the space off the forgotten list once the
decline settled and the same grant's welcome came again, stays held, and
is answered as any held space; declining it again replaces the decline
(below). A device whose forget fails after the decline's commit forgets
what is left of the space before it takes the space up again by any
route and before the decline settles. The device
declines nothing, and the space stays held with nothing signed or kept,
when it holds no administering device's keys to seal to, when the
requests would name no grant or more than 64, when it can open no member
connection and keeps no deposit for any peer, and when it keeps 64
declines that are pending (below). A device that can open member
connections but keeps no deposit declines: its requests then reach an
administering device only over a member connection with it, and a
decline none reaches ends unconfirmed.

The device hands a decline's items over member connections and keeps its
deposits as a leaver does ("How the leaver sends"): each item to the
device it is sealed to, once on each member connection with that device,
once its `Identify` has verified, whether or not the two share a space
then; and each deposit under the sender's rule
([transport.md](transport.md), "A sender keeps what was refused"). In an
unhosted space member connections are its only way. An administering
device deposits its answer at the peers of the space it knows ("The
answer"), and the device that declined follows the space at no peer, so
while a decline is pending the device also collects its device mailbox
([transport.md](transport.md), "Collecting a device mailbox") at each
peer its `declined` record names, whether or not it is connected to that
peer, on a collecting connection of its own as at any peer
([transport.md](transport.md), 3.12 What a peer learns of a device); it
stops collecting at a peer once no pending decline names it. At a peer it
is connected to, it collects as it does there anyway. At any other, it
collects after the peers it is connected to, and no other work of the
device waits for such a collection: at most 8 run at once, for all its
declines, the peers of earlier declines taken first; each ends at most
30 seconds after its opening began, answered or not, and closes its
connection. It collects at such a peer again no sooner than 60 seconds
after a collection the peer answered with its items, and no sooner than
a wait drawn at random from half to all of a bound after one that failed,
that the peer refused or that met the 30 seconds: the bound is a minute
after the first such collection in a row, doubled after each further
one, to at most an hour. A decline is
**pending** until an acknowledgement of each of its requests has been
taken ("An acknowledgement at the leaver", "At a decliner"), when it is
**confirmed**, or until `mailbox_retention` ([overview.md](overview.md),
"Every timer"), 30 days, has passed on the device's timeline since it
declined, when it is **unconfirmed**. An acknowledgement taken ends its
request's items, and the device deletes the `deposit` records whose item is
one of them in the same commit. The commit that settles the decline,
confirmed or unconfirmed, keeps the outcome and the `T` at which it
settled, and no item, no key and no peer, and deletes every deposit of
the decline: the device hands an unconfirmed decline's items over, and
collects for it, no more. The client
tells its application once that a decline is confirmed, or once that it is
unconfirmed. It keeps a settled decline until `mailbox_retention` has
passed since it settled, so that its application can read the outcome, and
keeps at most 64 declines: a decline kept past the bound deletes, in its
commit, the settled decline that settled first, and with 64 pending the
device refuses to decline.

A new grant's welcome for a declined space is followed, checked and held
again, as for an ignored one: the forgotten list knows the grants the
space was declined under. A pending decline of the space goes on beside
the held space. Its requests name the old grants, so an administering
device refuses one as `Stale` (section 3.17, step 7) while the member it
names holds a grant it does not name, and answers one whose member it
holds out by a removal under the grants it names, as any ("The answer"):
a decline of a person's grant is still confirmed when the new grant is of
the device. Declining the space again replaces the decline: in the commit
that keeps the new one, the device deletes the earlier record and the
deposits whose item is one of its, as a leaver that asks again does.

When the device takes up a space it has a pending decline of, the decline
ends: by a route of its own, by a welcome it keeps, or by its
application accepting the space held again, naming it as expected, or
taking it off the forgotten list. In one
commit the device deletes the decline's record and the deposits whose item
is one of its, and hands its items over no more. A request an
administering device took before then may still remove the member it
names, under the grants it names: a member granted again since by a new
grant is not removed, since the request is `Stale`, but one still in under
those grants is, and the device learns it as any removal of itself. A
settled decline stays as it is, beside a space held again or taken up
under the same grants, and says nothing of it. A space held in memory
only has its decline, and its deposits, in memory only, and a restart
loses them.

**The person's other devices.** A grant of the person reaches each of the
person's devices, and each that holds welcomes holds the space on its own.
So that the person answers a decline once, a device that declines tells
the person's other devices by a **decline notice** (section 2.13), which
travels in the person's personal space ([identity.md](identity.md), "The
person ID and the personal space"): the space every device of the person
follows, through peers and over member connections alike, and that no one
but the person's devices may be granted. Nothing else carries it, so a
notice needs no peer, dials nothing, and keeps nothing of its own to
retry: it reaches each device as the personal space syncs.

*Sending.* Once the decline's commit is made, and only when its requests
include one for the device's person, the device writes one
`frasil:welcome-declined` unit in the system stream of its personal space
([units.md](units.md), "Frasil's own units"), its own commit, whose
content is a decline notice signed by the device: the space; key 3, the
grants the request for the person names; key 4, the most senior grant in
force of the person in the held roster ([roster.md](roster.md), 3.2 The
roster at a place); a notice ID drawn from a secure random source; the
person; the device; and `expires_at`, its wall clock plus
`welcome_retention` ([overview.md](overview.md), "Every timer"). It writes
none:

- when the decline has no request for its person, or that request names
  no grant, as for a decline of its device member alone, which reaches no
  other device;
- when the person's most senior grant in force in the held roster is not
  among the grants that request names, so that key 4 could not be one of
  key 3's;
- when its person's list, as it holds it, vouches for no device or
  passkey member but itself ([identity.md](identity.md), 3.5 What a list
  vouches for), or it holds no list of its person;
- when the space is held in memory only, which would put its ID at rest
  in the personal space;
- when it does not know its person, its personal space, or its wall
  clock, or does not follow its personal space;
- when its secure random source gives no notice ID;
- when it may not write in the personal space, or the write fails.

A notice it does not write, for any of these reasons or because it
stopped after the decline's commit, is not written later: the person's
other devices then go on holding the space, to be answered on each. The
decline stands either way.

*Taking.* A device reads a `frasil:welcome-declined` unit only in the
system stream of its own personal space: once its replica accepts the
unit and the device can open it, and every such unit again each time the
device opens. Such a unit anywhere else is kept and its content ignored.
It checks the notice, in order:

```text
1. Both maps read, with the types, lengths and order of
   section 2.13, key 4 among key 3's; key 1 is 1.             else Malformed / UnsupportedVersion
2. Key 6 is this device's person.                              else WrongPerson
3. Key 7 is not this device: a notice of its own is skipped,
   and changes nothing.
4. This device's person's merged list, as it holds it now,
   vouches for key 7: an active list member that is a device
   or a passkey member, has not forked, and is not waiting
   (identity.md, 3.5 What a list vouches for).                 else UntrustedSigner
5. It holds key 7's keys, which hash to its device ID.         else NoHybridKey
6. The signature verifies.                                     else BadSignature
7. check_expiry(expires_at, its wall clock,
   welcome_retention, 60) (overview.md, 6.6).                  else Malformed / Expired
8. It keeps no `notice` record of the notice ID.               else Replayed
```

A refusal changes nothing. Some refusals can pass: `UntrustedSigner`
and `NoHybridKey`, until the device's list of its person vouches for the
signer and holds its keys; `Expired` for want of a wall clock; and
`Malformed` at step 7, an `expires_at` beyond the bound, as a declining
device whose wall clock runs ahead of this one's gives. The device reads
such a notice again from time to time while it runs, as it reads a unit
it cannot open yet and a notice it does not take for want of room for its
record (below), keeping at most 256 such units to read again, the one
kept longest out first; it reads them all again when it next opens. Any
other refusal is final.

A notice that passes is **taken**, in one commit
([at-rest.md](at-rest.md), 3.3 Committing) that keeps a `notice` record
of it ([at-rest.md](at-rest.md), "Tables": its ID, the space, key 3's
grants, the `T` of the device's timeline, `expires_at`, and what taking
it did, when it did anything) and does what the device's own state of the
space calls for:

- A space the device keeps as its own, accepted, followed by a route of
  its own or kept by a welcome: nothing. The roster removes it if an
  administering device acts on the declining device's request.
- A space the device holds for the application, whose roster, by the
  device's own resolution, grants the device's own device member nothing
  and grants its person at least one grant in force, every one of which
  key 3 names: the device forgets it as ignoring does, in that commit
  putting it on the forgotten list as ignoring puts it, then forgetting it
  and each log held with it. It signs, sends and dials nothing for it: the
  declining device asked already. A space held under a grant of the
  device's own device member stays held, whatever key 3 names: key 3 is
  read only as grants of the person, and the person's other devices have
  no say over a grant of this device. So does a space held under a grant
  of the person that key 3 does not name, such as a new grant.
- Any other space, one the device does not follow, follows only to check
  a welcome, or has on its forgotten list: when the device's policy holds
  and the application does not expect the space, and the space has no
  entry on the forgotten list that the device made itself, the device
  puts it on the forgotten list with key 4 as its grant, marked as an
  entry a notice made (below, "The forgotten list"); an entry a notice
  made that does not name key 4 is replaced so, and one that names it
  stays as it is. The device cannot tell, for a space it does not hold,
  whether key 4 is a grant of its person: the mark makes its first
  welcome checked against the roster before the entry counts. An entry
  the device made itself stays as it is: a welcome of a new grant then
  passes step 5 and is held, to be answered on this device. A device
  whose policy keeps every welcome, and a space the application expects,
  take nothing here: their welcome is kept.

The client tells its application once that a held space went this way,
when one did. The notice adds no decline to the device's own: the device
signed no request, and lists none. A `notice` record says what taking the
notice did: that it forgot a held space, that it put the space on the
forgotten list, or, when it says neither, nothing. A device that opens
with a log of kind 4 whose space a `notice` record names as one taking
the notice forgot, held no later than the record's `T`, forgets it as
taking the notice did, so a restart between the commit and the forget
finishes it; a record of a notice that did nothing forgets nothing, then
or later, whatever the space's roster has come to say. A device that
holds a space while it keeps a `notice` record of the space puts in its
`hold` record a `T` after the record's, even in the same second, so that
a later hold is never taken for one the notice forgot. A notice therefore
acts once: taken again from the personal space, or carried there again
by any of the person's devices, it is `Replayed` while its record is
kept, and `Expired` once its `expires_at` has passed; a space held again
after it was taken, as once the application took the space off the
forgotten list (`Device::unblock_forgotten`), expected it or followed it
by a route of its own, stays held.

A record is **spent** once the device's wall clock is past its
`expires_at` and its timeline is more than `welcome_retention` plus 60
seconds past the record's `T`; the device deletes a spent record as it
opens and whenever it takes a notice, and keeps every other. The second
bound holds a record for as long as the notice could be good from the
time it was taken, whatever the wall clock says while the device runs
(section 4, "A notice acts once"). The device keeps at most 4,096 records
that are not spent: with that many, it takes no notice, and reads the
notice again as above once one is spent.

Between the person's devices:

- **Both decline.** A device that declined the space itself holds it no
  more, and its forgotten list names key 4 already: taking the other's
  notice changes nothing there. Each device's decline goes on: an
  administering device removes the person on the first request it takes,
  and answers the other, whose member it then holds out by that removal
  ("The answer"), so both are confirmed, and neither device signs more
  than its own requests.
- **The declining device takes the space up again** (accepting it held
  again, expecting it, a route of its own), which ends its decline
  ("A declined welcome"). Its notice is not withdrawn: the other devices
  forgot the space already, and keep it on their forgotten lists until
  their application takes it off, a route of their own takes it up, or a
  new grant's welcome passes step 5.
- **A device removed from the person.** A notice is checked against the
  person's list as the receiving device holds it when it takes the
  notice: once that list holds the signer's revocation, the signer's
  notices are `UntrustedSigner`; before, they are taken (section 4, "A
  notice is as fresh as the receiver's list").

**The forgotten list.** Forgetting a space does not leave its roster: a
signer still hands over, and a peer still holds, the welcome of the grant
that reaches the device. So a device that forgets a space by its own
choice while the space's roster still grants it, directly or through its
person, puts the space on its **forgotten list**, at rest as a
`forgotten` record ([at-rest.md](at-rest.md), "Tables"), with the grants
by which the roster reached it then: the most senior grant in force
([roster.md](roster.md), 3.2 The roster at a place) of its device and of
its person, one or two event IDs. A grant keeps its ID through a
checkpoint, whose record names each member's most senior grant
([roster.md](roster.md), 2.8 The checkpoint record), and a change of a
member's level or capabilities keeps its grants. From then on:

- A welcome for a listed space that names an event the entry names,
  among its grants or the events it remembers, fails step 5 with nothing
  followed or fetched.
- Any other welcome for a listed space is followed and checked as above.
  Once checks 1 to 4 pass, a grant by which the roster now reaches the
  device that is not among the entry's grants, which an administrator
  signed after the forget, passes step 5: the device keeps the space and
  deletes the entry. The grants compared are the most senior grant in
  force of the device and of its person, as when the entry was made,
  whichever event the welcome names: a grant signed while an older one
  of the same member stays in force leaves the older one the most senior
  ([roster.md](roster.md), 3.2 The roster at a place), so its welcome
  rests on the entry. An administrator brings such a space back by
  removing the device, or its person, and granting it again. Otherwise the welcome rests on the admission the
  device forgot the space under, as a later delivery or the answer to a
  welcome request does: the device forgets the space again, and the entry
  remembers the welcome's event, so that the same welcome, collected again
  from the mailbox's start or handed over again, costs no fetch.
- A welcome whose checks 1 to 4 fail, or whose event does not arrive,
  leaves the entry as it was, and the space forgotten, though its roster
  reaches the device: a welcome that fails its checks brings nothing
  back.

An entry **a notice made** ("The person's other devices", above), for a
space the device did not hold, names one grant, the notice's key 4, which
the device took on the word of a device of its person and could not check
against the space's roster. Until a welcome's check confirms it, the
entry is marked so, and is read otherwise:

- A welcome for the space is followed and checked as above whatever event
  it names: the mark makes the entry fail no welcome at step 5 before its
  checks.
- Once checks 1 to 4 pass, the welcome rests on the entry only when the
  roster, by the device's own resolution, grants the device's own device
  member nothing and the most senior grant in force of its person is the
  entry's grant: the device forgets the space again, and the entry loses
  its mark and remembers the welcome's event, as an entry the device made
  itself. Otherwise the welcome passes step 5 and the device deletes the
  entry, so a grant of the device's own device member, which a notice
  cannot name for it, always comes back.

An entry remembers at most 16 events, the oldest out first. The list
holds at most 4,096 spaces the device forgot itself, the one forgotten
longest ago out first, and apart from them at most 256 entries a notice
made, the oldest of those out first: an entry a notice made never takes
out an entry the device made itself, and one confirmed by a welcome
counts as the device's own from then on. The
application can read the list and take a space off it; the next welcome
for that space is then followed as any other: a copy in the device
mailbox at a peer, which the device collects from the mailbox's start, or
one a signer still keeps waiting, which it hands over on the next member
connection between the two. A signer keeps a welcome waiting until the
newcomer signs an event in the space after the grant, or until
`welcome_retention` passes ("A welcome that waits"), so a space taken off
the list comes back over the next member connection with its signer
while the signer's welcome waits. A space the device follows by a route of its
own, as the Result of an exchange, on a direct connection, or by an
application's route, leaves the list: the device or its application asked
for it. A space the device forgets because it left it or was removed
from it, whose roster no longer reaches it, goes on no list: a welcome of
a grant that no longer reaches it fails step 4, and an administrator's
new grant is followed as any. Nor does a space dropped for the device's
own erasure, which the device forgets with no log to name its grants by
(above). A space kept in memory only ([at-rest.md](at-rest.md), "A
memory-only log") has its entry in memory only, and a restart loses it.

### 3.11 The newcomer's snapshot

A newcomer admitted from now on, and a restored member, start from a space
snapshot, whose format is [units.md](units.md)'s and which travels under
its sender's scheme-2 signature. It carries, as the sender holds them:

- the **body keys** of every space event the sender opened that the
  newcomer cannot open with the keys it will hold: the genesis, the roster
  it joins, and its admitting event's past;
- the **device lists**: every event the sender holds of the list of every
  person a roster in the snapshot names, now or before, since a list is
  verified from its first event, naming in the snapshot's key 15 those at
  the place of its base, which the newcomer counts at the base ([roster.md](roster.md),
  section 3.11, "A list at an event's place");
- the **rosters along the grant path**: for every space this space grants,
  transitively, its space events and storage events, and the anchors among
  their parents, with their body keys, and stubs for the units they name as
  parents;
- the documents' history-free state.

The administering device that signs an admission by code, setup code,
lookup or access request publishes the snapshot right after it, sealed
under the admission's state. In order, it MUST:

1. upload the snapshot as an object ([units.md](units.md)), and the
   stream snapshot objects it names, to the peers its welcome names;
2. write a `frasil:body-keys` unit in the system stream, sealed under that
   state, that carries body keys the snapshot carries, the first 1,024 by
   event ID when it carries more, and lists every one of those objects in
   `objects`, so that peers keep them ([peers.md](peers.md), "Objects");
3. name the snapshot's locator in the newcomer's welcome.

A host of nearby pairing also hands it over the connection. The newcomer
fetches the snapshot by that locator under the read credential of the
admission's state, and MUST use it before it places the space's events. A
newcomer that finds no snapshot, or an incomplete one, asks any member,
since every member that holds the space can make one. No record keeps the
wait at rest ([at-rest.md](at-rest.md)): a newcomer that restarts before it
has used a snapshot asks any member for one, as if it had found none.

**A newcomer through a granted space.** When a space C that a space X
grants, directly or through spaces between, admits a member "from now
on", X breaks for it ([keys.md](keys.md), 3.10 Cascades), and that
member's devices hold, of X, only the keys of X's response that broke
and of what follows it. No welcome names a snapshot of X for them: such a
device learns that it needs one only from X's log, once it holds that
response's keys. A member that C admits with history after X broke for an
earlier member is in the same place: it holds the keys of that break and
of what follows, and nothing hands it X's past, so it reads X from a
snapshot on, as a member admitted "from now on" does. A replica of X
**asks for a snapshot** exactly while all three of these hold:

1. it holds X's log, started from no space snapshot of X, and awaits none
   that a welcome or an invite's drop names;
2. the device is not X's founder, and the replica cannot open X's
   genesis;
3. it holds the content key of a rotation of X's log whose sealed `break`
   is set.

A device that can open X's log from its genesis never asks. The replica
sends `SnapshotWant` ([units.md](units.md), 2.14 Sync messages) to a member
it syncs X with on a member connection, as each sync session starts, and
once within a session that did not start with it, when what arrives makes
the three hold. It holds nothing back meanwhile, unlike a newcomer that
awaits its snapshot: it places what arrives and syncs on as before. It
takes a `SnapshotOffer` only on a session it asked on, from the member the
connection identified, which signed it; it uses it as
[units.md](units.md), 3.10 The space snapshot says, the units of the past
of the base that it placed before included ([units.md](units.md), 3.9
Placing against stubs, "A base"), and judges what it holds again. No
record keeps the ask at rest: after a restart, the three are read again
from what the replica holds.

While no member answers, as where every member it reaches makes no such
snapshot, the replica holds X's events as it did before it asked, none of
them judged: the device reads nothing of X and writes nothing there, syncs
X on, and asks again at each new session. The ask holds back nothing, in X
or in any other space.

**A base that may still give way.** Taking a snapshot does not end the
ask by itself. The ask ends when the replica opens X's genesis, or when,
holding a base, it judges X's log and its view grants the device. A
replica that started from a space snapshot, here or as a newcomer from a
welcome, holds a **replaceable** base while its view does not grant the
device, the base is not yet in use ([units.md](units.md), 3.13 "An
acknowledgement from a base"), and it holds the content key of a
rotation of X's log. A snapshot that lacks body keys the device needs to
judge the log keeps it so. While its base is
replaceable, the replica asks too: once within a session with a member,
when it holds every event that member's `Heads` named and its view still
does not grant the device. A `SnapshotOffer` it takes then, on the terms
above, takes the base's place: the replica discards the replaceable base
first, places again the units its stubs stood for, and uses the new
snapshot. Once the view grants the device, the replica checks the
snapshot's sender ([units.md](units.md), 3.10, "Using it"): a base it
keeps is in use, and does not give way again before the device restarts
([units.md](units.md), 3.13). A base it discards on that
check, as one whose sender the view shows removed, leaves the replica
holding X's log as it held it before the base: a replica that placed the
log first asks again as a device through a granted space does, and syncs
on; any other waits for a snapshot as a newcomer does. No record keeps
whether a base is replaceable: after a restart it is replaceable exactly
while the view does not grant the device and the replica holds the
content key of a rotation of X's log, whether or not it was in use
before.

**How often.** A replica sends at most one `SnapshotWant` on a sync
session, and takes at most one `SnapshotOffer` on it; one whose base it
then discards asks again at its next session. A replica whose base is in
use asks a member, on the same terms, for fresh history-free states of
documents behind its base, and takes of the offer only those
([units.md](units.md), 3.8 Rebuilds, "A document behind its base"); its
base stays. A member answers the first
`SnapshotWant` of a sync session, and any later one on that session with
nothing. So a device that goes on asking costs a member at most one space
snapshot per sync session with it.

**Answering a `SnapshotWant`.** A member answers with a space snapshot at
its heads, made for:

- a device the roster grants directly: the grant in force;
- a device that X reaches, in the member's merged view, through a space
  principal (T, `R`) in force ([keys.md](keys.md), 3.4 Notices and space
  principals) whose space T reaches the device, which propagates there
  and holds the grant seed of `R`, in the member's view of T: the first
  valid event of X, in canonical order, whose notice admits that
  principal. Where several principals in force qualify, the member takes
  the one whose such event comes first in canonical order.

It answers any other device, and every device while it cannot make one
(such as while it misses the snapshot it started from, holds a base
that is not yet in use, or holds a document behind its base), with
nothing. So a member whose view of X does
not yet hold X's response to the device's admission answers with nothing:
no principal in force there is one the device holds the grant seed of,
and the member holds no state of X that the device can open. The device
asks again at its next session, or another member. A snapshot made at
such a notice carries what a newcomer's does: the body keys of the space
events other than that event and those that follow it, the device lists,
the rosters along the grant path, and the documents' history-free state
sealed under X's current state, which the principal's devices hold. It
carries no key of a state before the break and no unit sealed under one.

### 3.12 Top-ups

The **top-up set** of a member admitted from now on is every space event
and every unit sealed under a state from before its break that is not in
its break's past. A state is from before the break when none of its
rotations is the break or follows it. So a rotation concurrent with the
break is in the set, as is every event sealed under it.
The snapshot carries the body keys of that past, and the documents' state
in place of its units; events after the break are sealed under states the
member holds or receives ([keys.md](keys.md), "Deliveries"); so only
events concurrent with the break remain: a change written while the member
was admitted, a delivery, or a body-keys unit written before its author
saw the break. Such an event stays held (`Sealed`) at the member until it
receives the body key, and every event after it waits for it.

Any writer that opens an event of a member's top-up set whose body key that
member has not received waits its rank delay ([keys.md](keys.md)'s
cascades, over the space's writer devices, with the event's ID as the
trigger). If no body-keys unit after the break carrying that key has
arrived by then, it writes one in the space's system stream
([units.md](units.md)), sealed under the current state. A body-keys unit
concurrent with the break is itself in the top-up set, so it does not
count. Two units with the same key are harmless. A body key reveals one
event's sealed part and nothing of any state ([keys.md](keys.md), "The
space event's body"; [units.md](units.md), "The seal"). A writer that
cannot upload hands the keys over the member channel in the same form.

**After a checkpoint.** A checkpoint does not end a top-up. With a
checkpoint in effect, a writer reads the top-up sets of each stretch of
the chain in effect before the last checkpoint, as the view that judges
the stretch's events ([roster.md](roster.md), section 3.15.5,
"Verdicts"). An event of a break's top-up set there whose body key no
body-keys unit after the break in that stretch carries stays owed until a
body-keys unit valid in a later stretch, or in the last checkpoint's
world, carries it. The writer waits its rank delay and writes the unit as
above, sealed under the current state, so the key opens where any
top-up's does. Until it arrives, the event stays held at the member, and
every event after it waits for it, a checkpoint over those events
included ([roster.md](roster.md), section 3.15.2, "Step 8 at a replica
that cannot open part of the past"). A writer that holds the body key of
such an event does not forget the stretch until a valid body-keys unit
carries it ([roster.md](roster.md), section 3.15.6). A writer that forgot
the event before this rule, or a device below `write`, no longer holds
its body key or writes none: if no writer holds it, the member is not
given the key.

**States no delivery reaches.** Every member is owed, the same way, the
body key of each space event that [roster.md](roster.md), section 3.9
("Body keys of states no delivery reaches") names: one sealed under a
state with a rotation that is void, or late under the chain in effect. A
writer publishes it only for an event it opened under keys it holds, never
under a body key handed to it, and only once it judged the event. The
event's ID is the trigger, and the rank delay counts from when the writer
first found the event owed: when the checkpoint that leaves its rotation
late took effect at the writer, or when the writer found the rotation
void. Its first sight of the event may be much earlier, and every writer
would then be due at once. A writer that restarts counts again from when
it next finds the event owed. A body-keys unit that is not valid, such as
one that is itself late, does not count. The unit is sealed under the
current state, so it opens only at the devices that hold that state: the
members inside it, at every level, and the devices of each space member
that its space wraps reach.

### 3.13 A granted space's roster at a device outside it

A device of this space that is no member of a space this space grants
cannot fetch that space's log, however it was admitted. A newcomer
admitted "from now on" starts from the log entry its snapshot carries for
the granted space (section 3.11). Every such device takes the granted
space's later events from the `frasil:granted` units it holds of this
space's system stream: their events and the body keys of the granted
space's space events. It builds or extends its replica of the granted
space from them, and judges the granted space's roster from that replica as a member
of it does ([units.md](units.md), 3.11 "Granted copies"; [roster.md](roster.md),
3.11 "A granted space at a device outside it"). A member of the granted
space takes from those units the signed events it lacks, and follows the
granted space's own log for the rest.

A writer that cites, in a response, an event of a granted space whose body
key some member of this space lacks also publishes, by section 3.12's
rules, the body keys of that event and of the granted space's events it
has not yet covered. Without the body keys of the granted space's events,
a device outside it holds every unit written through that grant pending.

### 3.14 Access requests

A member that cannot open a nested space asks for access in a space that it
and that space's administrators both read, usually the parent. The request
is **targeted** at administering devices, never broadcast and never written
as a unit: an item in their device mailboxes, sealed with
[transport.md](transport.md)'s item seal and the content name
`frasil/access-request`, or, with [ext-ephemeral.md](ext-ephemeral.md), an
ephemeral message targeted at them. A member at `read` MAY send one. The
requester names the administering devices it can see; a device that does
not administer the target ignores it.

An administering device of the target checks, in order: both maps read
(else `Malformed`); key 1 is 1 (else `UnsupportedVersion`); the fields have
their types and lengths, the target is not the carrier, and the level is
`read` or `write` (else `Malformed`); it holds the requesting device's
keys, which hash to its device ID, from the carrier space's records or any
other source ([crypto.md](crypto.md), "A device's keys"; else
`NoHybridKey`); the signature verifies (else `BadSignature`); the device
reaches the carrier through the named member (else it ignores the
request).

Answering is granting: the administrator grants the member in the target
space, `via` = `none`, with the person's list heads in the refs, publishes
the list if the target lacks it, and sends welcomes. Declining sends
nothing. `administer` is never asked for this way.

**Welcome requests.** A member device that holds no key of a space, as a
device that erased the space for its own erasure and was told by a peer
that the erasure is late ([peers.md](peers.md), "A device's own erasure"),
asks for a welcome: an item in the device mailbox of each administering
device it names, sealed with [transport.md](transport.md)'s item seal and
the content name `frasil/welcome-request`. An administering device of the
space checks, in order: both maps read (else `Malformed`); key 1 is 1 (else
`UnsupportedVersion`); the fields have their types and lengths and the
reason is 1 (else `Malformed`); it holds the requesting device's keys,
which hash to its device ID, from the space's records (else `NoHybridKey`);
the signature verifies (else `BadSignature`); the device is a member at
its merged roster, directly or through a person whose list holds it, at
any level (else it ignores the request). It then sends the device a
welcome (section 2.10) naming a delivery that holds a wrap for it and a
space snapshot it publishes as for a restored member (section 3.11),
sealed to the device's mailbox, once per request ID. A request grants
nothing: the device's own grant decides what it reads, and the welcome's
checks (section 3.10) are the same.

### 3.15 Invite links and guests

- [ext-invite-links.md](ext-invite-links.md) admits by an invite link,
  claimed with no administrator online, through roster.md's invite hook. A
  core implementation never signs an invite grant, treats member type 3 as
  roster.md says, and shows `via` = `link` like any other `via`.
- [ext-guests.md](ext-guests.md) gives a guest's session its expiry (offer
  key 13), keeps nothing of it at rest, and hands such a guest its snapshot
  over the member channel. A core implementation never puts key 13 in an
  offer, and a core joiner refuses an offer that carries it as `Malformed`.

### 3.16 A member of another space

An administrator of a space MAY grant a device that, in its current view,
another space it holds (the **known space**) grants directly: by that
device's ID, with the keys the known space's grant names, which the ID
commits to ([roster.md](roster.md), "A device's keys"). No code is
compared and no peer is needed. The grant is a device grant at `read` or
`write`, or at `administer` at a rank at most the granter's own, with
history, and `via` = `none`. Before it signs, the granter checks, in
order, and refuses the grant when one fails; nothing is signed or sent for
a refusal, which is the granter's own and has no class on the wire:

1. The granter administers the space.
2. The known space reaches the granter. A device the known space no longer
   reaches is no longer sent its changes, so its view of that roster is not
   kept current.
3. The known space's roster grants the device directly, not only through a
   person.
4. That grant carries no `session`: the device is not a guest there.
5. The known space reaches the device, which has not forked there
   ([roster.md](roster.md), "Grants of spaces and effective membership"): a
   grant with no effect, such as one in a restricted space whose parent
   does not reach the device, vouches for nothing.
6. The space does not reach the device yet, directly, through a person or
   through a space.
7. A restricted space's parent reaches the device
   ([ext-restricted-spaces.md](ext-restricted-spaces.md), "Membership of a
   restricted space").

Then roster.md's checks of the change apply as for any grant, the rank's
among them. Replicas check none of the seven: the grant is an ordinary
device grant, valid by roster.md's rules alone.

The grant commits at once, offline, and the granter reports it once it
commits, whatever becomes of its welcome. The welcome is sealed to the
device's X-Wing key, which every device grant carries
([roster.md](roster.md), "A device's keys"), and waits at the signer, kept
at rest in the grant's own commit, as section 3.10 says: a member
connection with the device hands it over, and the signer deposits it in
the device's mailbox at the peers it is connected to, as for a person's
grant, before and after a restart. Over a member connection, the device takes it only
from the signer: the two devices meet on a connection formed for any
space they share, such as the known space, and the granted device follows
the space, attaches it there, and keeps it once the checks of section 3.10
("Taking a welcome") pass.

What the grant proves is only that some administrator of the known space
granted that device ID there; the welcome opens for that device alone. It
proves nothing about the device's person, and the known space's later
changes do not reach the new grant: a removal from the known space leaves
the device in this one until an administrator removes it here.

### 3.17 Leave requests

Roster events need `administer`, and a self-removal never rotates, so a
member that is not an administering device leaves by request: a guest
([ext-guests.md](ext-guests.md)), a device member, or a person through one
of its devices. An administrator leaves by its own self-lowering event, and
a writer heals; a device that declines a held space asks by request
whatever its level (section 3.10, "A declined welcome").

A device that leaves by request names, each in a request of its own, its
own device member and its person, each that the merged roster holds:
leaving through one alone would leave it in the space through the other.
A request for its person asks for the person's removal, which ends every
device's path through the person ("The person's other devices", below).

The leaver signs each request (section 2.13) and sends it as an item
sealed to each administering device's mailbox ([transport.md](transport.md),
"The item seal"), which it deposits at the space's peers and hands over
member connections with that device, and, with
[ext-ephemeral.md](ext-ephemeral.md), also as an ephemeral message targeted
at them ("How the leaver sends", below). A member at `read` may send it
every way. An administering device checks, in order:

```text
1. Both maps read, with the types, lengths and order of
   section 2.13; key 1 is 1.                                   else Malformed / UnsupportedVersion
2. It holds the signing device's keys, which hash to its
   device ID: from its device grant, the person's list, or
   any other source (crypto.md, "A device's keys").            else NoHybridKey
3. The signature verifies.                                     else BadSignature
4. The space ID is this space's.                               else WrongSpace
5. The member is in the merged roster.                         else NoSuchMember
6. The signing device is the member, or for a person an
   active list member of the person's merged list that is
   a device or a passkey member, has not forked, and is
   not waiting (identity.md, 3.5 What a list vouches for).     else NotTheMember
7. The named grants are exactly the member's grants in force.  else Stale
8. The member is below administer, or this device's rank is
   at least the member's (roster.md, 3.6 Authority at the
   place, step 2).                                             else HigherRank
9. After its rank delay over the request's candidates
   (keys.md), with SHA-256 of the signed request as the
   trigger, unless a removal of the member has arrived:
   steps 5 to 8 again, then remove the member in a roster
   event that rotates.
```

A refusal at any step is a decision on this request alone, and sends
nothing, but for the answer to a request whose member is out already ("The
answer", below). In step 6 a revoked, forked or waiting
list member signs for no one, and nor do a recovery key and an agent,
which never write. A device that does not administer checks steps 1 to 3
of a request it receives and keeps nothing.

A request that fails step 2 may be one whose signing device's grant, or the
person's list, has not reached the administering device yet. The device
keeps it, in memory, with its first sight, and takes it again from step 1 as
the keys may have arrived, while it administers and holds the space: at most
64 such requests, at most 16 of them for one space, each until
`welcome_check_limit` ([overview.md](overview.md), "Every timer"), 10
minutes, has passed on its timeline since its first sight. Past 16 for a
space it drops that space's oldest, and past 64 the oldest of all, so that a
later request is kept whatever came before it, and a kept request is dropped
once 16 later ones for its space, or 64 in all, have arrived. A request it
dropped comes back only if it arrives again, as when the device collects its
device mailbox from the start again (below); one that reached it only as an
ephemeral message is lost to it.

**Who acts.** Step 8 asks of a request what step 2 of roster.md's
authority at the place asks of the removal that step 9 signs, in the
merged roster: an administrator of any rank removes a member below
`administer`, and removes another administrator only of a rank at most
its own. Steps 1 and 3 to 6 of that authority still apply to the event.
A request gives no device an authority it lacks; it only makes one that
holds it act. The **candidates** of a request are the administering
devices of the device's view, other than the member, that step 8 lets
remove it: every one for a member below `administer`, and for an
administrator those of a rank at least its own. Only a candidate waits
and signs, so a device that may not remove the member signs no removal
that would be void. When no administering device may remove the member,
each refuses the request with `HigherRank`, and the member stays until it
is removed otherwise. The removal of an administrator changes who
administers, so it is the only change of its roster event and names its
twin (roster.md, 3.6 Authority at the place, step 3, and 3.8 The twin);
like any removal of another member, it rotates.

**When it signs.** Steps 5 to 8 hold when the device signs, not only when it
takes the request. A request that waits keeps its member, the grants it
names and its signing device. Once the delay has passed, the device runs
steps 5 to 8 again against the merged roster and the person's list it then
holds; a request that fails one is refused then, with that class, and
nothing is signed for it. So a request whose member was removed and granted
again while it waited is `Stale`, one whose signing device was revoked from
the person's list or forked is `NotTheMember`, and one whose member was
raised to `administer` while it waited is acted on only by a device that
step 8 then lets remove it. The delay counts from the device's first sight
of the request, and its position is among the candidates of its view when it
acts. Steps 5, 7 and 8 and the signature are one step: no merge of the
roster comes between them. Step 6 holds of the person's list the device held
when the delay had passed. A device keeps one waiting request for a member,
since every valid request for it names the same grants (step 7): the one it
holds, with its first sight, while that one passes steps 5 to 8, and
otherwise the newer. A device that signs one roster event for several due
requests signs each administrator's removal in an event of its own.

An administering device need not keep at rest a request that waits for
its rank delay, nor how far it has collected its device mailbox at a peer
([transport.md](transport.md), 3.14 Mailboxes). One that keeps neither and
restarts collects its device mailbox from the start, takes each request
still there again, and counts the rank delay from that new first sight
([keys.md](keys.md), 3.11 The rank and the delay), so its wait only
lengthens. A request it then holds nowhere, one that reached it only as an
ephemeral message or over a member connection, as every request does in an
unhosted space ([ext-unhosted-spaces.md](ext-unhosted-spaces.md), 3.6
Leaving), and one whose mailbox item the peer has evicted or no longer
keeps, reaches it again when the leaver hands it over on their next member
connection ("How the leaver sends"), and its wait counts from that sight.
The leaver learns that its request was acted on from an acknowledgement
("The answer") or from its removal; until then it stays a member (section
4, "Leaving depends on administering devices"), and may ask again.

**How the leaver sends.** The leaver seals each request to each
administering device of its view whose keys it holds, from its grant or any
other source ([crypto.md](crypto.md), "Which key"), one item for each, and
keeps those items for each request, in every space, until they end (below).
It hands an administering device's items over each member connection with
that device ([transport.md](transport.md), "Over a member connection"),
once that device's `Identify` has verified, each once on each connection:
on a connection open when it leaves, and on each that opens later. It hands
an item to the device it is sealed to and to no other: no third device
carries it.

In a space it shows to peers, the leaver also keeps
a deposit of each sealed item at every always-on peer of the space it
knows, whether or not it is connected to that peer now: the peers that
granted it the space on a connection, and those the space's `peers`
record names ([at-rest.md](at-rest.md)). A peer it connects to that has
not granted it the space is not one; the client may wait a moment for the
answer of a connection that has not answered the space yet. Each is kept
under the sender's rule
([transport.md](transport.md), "A sender keeps what was refused"), and so
is deposited again until a peer accepts it or 30 days have passed. With
[ext-ephemeral.md](ext-ephemeral.md), it also sends each request as an
ephemeral message targeted at the administering devices of its view.

Before it sends anything, the leaver's client keeps, in one commit
([at-rest.md](at-rest.md), 3.3 Committing), the grants its requests name
as `state` key 4, the items of each request as a `leave` record
([at-rest.md](at-rest.md), "Tables"), and those deposits, so that a
restart neither loses what follows nor leaves it `Left` with nothing kept
to send. Each `leave` record names the member its request names. A client
whose requests would name, with those it named before in the space, more
grants than the 64 key 4 holds signs none and reports the failure. A leaver
that can seal its requests to no administering device, holding no such
device's keys, has nothing to keep: it signs nothing, does not record
`Left`, and reports the failure. One that can seal them, and can open
member connections, keeps them, whether or not a peer or an administering
device is in reach then, since a member connection that opens later carries
them. A leaver that has no later way to send has a way only when it knows a
peer of the space to keep a deposit for or can send the request as an
ephemeral message to an administering device connected to it then: one
that can open no member connection, and a guest whose grant carries
`frasil.nothing-at-rest`, which forgets the space as it sends its requests
([ext-guests.md](ext-guests.md), 3.5), and its `leave` records with it.
Without such a way it signs nothing, does not record `Left`, and reports
the failure; and when the ephemeral message is its only way and cannot be
sent, it reports the failure, stays `Left`, and may ask again.

**When the items end.** A request's items end, and the leaver hands them
over no more, when:

- an acknowledgement of the request arrives ("The answer");
- its merged roster holds none of the grants that `state` key 4 names in
  force for its device member or its person, as once it holds its
  removal;
- `mailbox_retention`, 30 days, has passed on its timeline since it kept
  them, as for a deposit;
- it asks again in the space, in the commit that keeps the new ones;
- it forgets the space, whose log takes its `leave` records.

In the commit that ends a request's items, the leaver deletes the
`deposit` records it keeps whose item is one of them, so that a peer is
sent none of them again. A request answered, by its acknowledgement or by
the roster as in the second case, is **acted on**: its record stays, with
no item, until the device asks again in the space or forgets it, or is
granted again (below). The roster answers the requests only when it holds
neither the device member nor the person under a grant in force: when it
holds one of them under a grant the requests did not name, the member was
granted again, not removed, and the requests' items end with their records,
as when their 30 days pass. A request past its 30 days that is not acted on
goes with its record.

The leaver's leave in a space is **acted on** while it keeps records of its
requests there, each acted on; its merged roster holds in force no grant of
its device member or of its person that the requests did not name; and
each of the two that holds in force a grant they named has a record of a
request for it. So the removal it asked for happened, by an administering
device's word or in its roster, and it has not been granted again since. A
leaver acknowledged for one member and still in through the other, whose
request for that one was never answered or went with its 30 days, is not
told it left. Once the roster holds a grant the requests did not name, the
leave is no longer acted on, and the leaver deletes its `leave` records in
the space.

A leaver that is `Left` may ask again: it signs its requests again, for
the grants in force then, and keeps and sends them as the first time.
`Left` does not refuse this; with [ext-guests.md](ext-guests.md), the
rest of the writer's decision refuses it as it refuses a first request.
In the commit that keeps the new items, the client deletes the `leave`
records of its earlier requests in the space, and the `deposit` records
whose item is one of theirs. A leaver thus keeps, for a space, the items
and deposits of its latest requests only, each for at most 30 days. Since an administering device keeps one waiting request
for a member, asking again removes the member once for the grants its
requests name; and since a request whose grants are no longer the
member's is `Stale` (step 7), one signed before a re-grant removes no
one.

Once it has sent its requests, and while its own
device member is below `administer` and a grant in force of its device
member or of its person is among the grants a sent request named, it
seals nothing under the space's keys (`Left`): no unit, system
units included, no key event, no roster event and no ephemeral message.
It still reads, syncs and receives, and signs anchors, which seal nothing.
No replica refuses an event for this: the rule binds the leaver alone. It
keeps what it received, unless [ext-guests.md](ext-guests.md)'s nothing at
rest has it delete what it holds at once, and discards whatever is wrapped
for it afterwards. `Left` binds a device only while its own device member
is below `administer`: a device raised to `administer` while its request
waits leaves as an administrator does, and a candidate may still act on
its request.

**The answer.** An administering device answers a request with a leave
acknowledgement (section 2.13) in two cases only:

- when it signs the removal of the request's member that step 9 asks for,
  for each request that removal acts on;
- when it takes a request that passes steps 1 to 4 and fails step 5, whose
  member its merged roster holds out by a removal, each grant of which is a
  valid roster event of that roster that granted the member it names, and
  that would pass step 6 for that member: the member was in the roster
  under those grants and is out of it now, by whichever removal, and the
  signing device is the member, or for a person a device that signs for it
  in the person's merged list the device holds (step 6). An event that
  granted the member is one whose changes grant it, or the successor that
  admits it as its claimant ([ext-invite-links.md](ext-invite-links.md)),
  or the root of a checkpoint's world whose record holds it
  ([roster.md](roster.md), 3.15.5 The world after a checkpoint).

It answers nothing else: not a request it refuses at any other step, one
for a member its merged roster never named or holds in, one naming an
event that is not a valid roster event of its merged roster or did not
grant that member, as before the grant reaches it, one whose signing
device could not have asked for the member, or one it still waits on; nor
one it drops in its wait because a removal of the member arrived. Among the candidates the first in rank order signs
the removal and answers; the others drop the request when the removal
reaches them, so one removal brings one answer unless two candidates
signed concurrently. A request that reaches an administering device again
after the removal, as the leaver hands it over again, is answered by that
device as in the second case.

In the second case a device answers, for one member in one run, at most 4
request IDs. The answer it last made for the member, in either case, it
sends again for a request with that request ID, with no new signature and
no new deposit; a request with another ID gets a new answer only while the
device has made fewer than 4 for that member in the run, and otherwise
none. It keeps the latest answer and the count of at most 256 members in a
run, the first it answers, and none of them goes before the run ends: once
it keeps 256, it still answers a removal it signs of another member,
keeping nothing of that answer, and answers no request of a member it does
not keep in the second case. A leaver keeps only its latest requests and asks
again only when its application asks, so one whose answer was lost hands
the same request over again and is answered again, and one that asks again
is answered for 3 more askings in the device's run; past those it learns
of its removal from its roster. A device whose keys the administering
device holds can thus have it sign no answer for a member it could not ask
for, and only 4 for each member it could.

The device seals the acknowledgement to the request's signing device, as a
device mailbox item, to the X-Wing key of the keys it verified the request
with (step 2), and sends it:

- over the member connection the request came over, at once, when it came
  over one, and otherwise over a member connection with the signing device
  while the device runs: on one open then, when the device next hands items
  over on it, or on the next that opens; it keeps at most 256 such answers
  in memory, each until it is handed over once, the oldest out first;
- in a space it shows to peers, as a deposit in the signing device's
  device mailbox at each peer of the space it knows, as a leaver does
  ("How the leaver sends"), kept under the sender's rule, once for each
  answer it signs; it keeps at most 256 answers waiting to be deposited,
  the oldest out first, and an answer stays waiting until the device has
  kept its deposits.

It keeps no answer to hand over at rest: one it could not hand over before
it stops is made again when the request reaches it again. A device thus
sends at most one acknowledgement for each time a request reaches it and
none for a request it refused, and the leaver, which hands each request
over at most once on each connection, causes at most one on each.

**An acknowledgement at the leaver.** The leaver checks an acknowledgement,
from its device mailbox or handed over a member connection, in order:

```text
1. Both maps read, with the types, lengths and order of
   section 2.13; key 1 is 1.                                  else Malformed / UnsupportedVersion
2. It keeps a `leave` record of the request ID in the named
   space that is not acted on, and its items name the
   signing device.                                            else UnknownRequest
3. It holds the signing device's keys, which hash to its
   device ID, from any source (crypto.md, "A device's keys"). else NoHybridKey
4. The signature verifies.                                    else BadSignature
5. Its merged roster of the space holds the signing device
   at administer, or holds the request's member out by a
   removal the signing device signed (roster.md, "The
   roster at a place").                                       else NotAnAdministrator
```

A refusal changes nothing. One that passes ends the request's items as
"When the items end" says, and the request is acted on. Step 5 reads the
roster the leaver holds when it takes the acknowledgement: a signer that
was lowered from `administer` after it removed the member is still
entitled, by its removal, once the leaver holds that removal; one the
leaver does not hold that for is refused, and its request stays open until
the roster settles it or another administering device answers. When an
acknowledgement makes the leaver's leave in the space acted on ("When the
items end"), the client tells its application that the space's
administering devices acted on its leave. When its items end because the
roster no longer holds the grants, the client tells nothing more than its
removal, which its roster shows; an acknowledgement that arrives after
that is `UnknownRequest`, so the leaver is told once.

**At a decliner.** A device that declined a held space (section 3.10, "A
declined welcome") holds no roster of it, and no `leave` record. It checks
an acknowledgement of one of the decline's requests by the same steps, in
the same order, its `declined` record standing for both: at step 2, the
record of the named space is pending and keeps items of the request, and
the signing device is among the devices the record lists, those its
requests were sealed to; at step 3, the device's keys come from that list
or any other source; and step 5 holds of every signing device step 2
passes, since the list stands for the roster the device held when it
declined. A device checks an acknowledgement against its `leave` records
first and its `declined` records next: a request ID, drawn at random,
names a request of one or the other. A refusal changes nothing. One that
passes ends the request's items, and the decline is confirmed once each of
its requests has had one ("A declined welcome"). An acknowledgement for a
request whose items ended, or for a decline that is settled or that the
device no longer keeps, is `UnknownRequest`, so the device tells its
application once.

**The person's other devices.** A request for a person removes the person,
which ends every device's path through the person, those of devices that
never asked included; a device of the person's that is also a device
member, or is in through another path, stays in.
`Left` binds only the device that sent the request: until the removal
reaches them, the person's other devices read, sync and write as before.
They read the removal as any removal of their person: what they sealed
concurrent with it is refused ([roster.md](roster.md), 3.10 The write
rule), and nothing sealed after it is wrapped for them.

## 4. Security considerations

- **One guess.** Towards the approver, the relay's last choice is the
  Request's commitment, which fixes `J_fields` and `nonce_J`; the approver
  draws `nonce_I` after it arrives. Towards the joiner, its last choice is
  the Response, which fixes `I_fields` and `nonce_I` before the joiner
  reveals `nonce_J`, which the commitment hides. Whichever side it
  completes first, the other side's code depends on a value it did not know
  when it chose. The codes match with probability 10^-6, and otherwise the
  two screens differ. The ephemeral keys are in the transcript, so a relay
  that seals to keys of its own changes both codes. This rests on both
  nonces and `request` coming from a secure random source.
- **What the code does not protect.** A person who confirms without
  comparing, or compares a code read to them over a channel the attacker
  controls. The display is committed, and a client MUST render it as text,
  never as markup.
- **Applications that compare for the person.** Two applications on one
  machine that compare the code over a local channel stand in for the
  person's eyes. The channel MUST authenticate both ends, as a check of
  the caller's code signature does, and the person MUST have consented to
  admitting that application; otherwise a local impostor confirms its own
  code.
- **An active relay** that substitutes ephemeral keys reads that one
  exchange's offer, keys, displays and list, and is then exposed by the
  codes. Expiry is committed, so a relay cannot extend it.
- **Lookups** trust the account's server at first contact: it can answer
  with a person of its choosing and relay that person's Join. The grant
  says `lookup`, applications show it unverified, and a later comparison
  detects the substitution. A prompt asks a person's device for its whole
  device list, so the device answers only a co-member, who already reads
  that list, and runs the code exchange for anyone else.
- **A setup secret is a bearer secret** until provisioning: whoever reads
  it first provisions the device, visibly, and a reset undoes it.
- **No proof of possession for a space.** A device that joins a space
  reveals its keys and signs nothing over them. The code authenticates its
  device ID, which commits to the keys, so a relay cannot swap them, and
  the grant names exactly that ID. A joiner that reveals keys it does not
  hold, such as another device's public keys, has itself compared the code:
  it gets a grant for a device ID that it cannot sign as, and whose wraps
  it cannot open, and the device that does hold them gains a grant it never
  asked for, which the approver could have made from any roster it reads.
  So it is for a device the roster grants already (section 3.2, "A device
  in the roster already"). Its rule shows that the approver's log holds
  no sign that the device acted on its grant, not that the device took
  nothing: joining signs nothing, so every member that has not written
  yet, and every member at `read`, qualifies. A person who confirms a code
  for keys that are not the device in front of them re-admits that other
  device on the same terms, by its removal and a grant equal to the one it
  held, at the cost of a rotation. That device takes no part in the
  exchange, and nothing hands it the new grant: no waiting welcome names
  it (section 3.10), and a member connection that delivers the removal
  first detaches it ([transport.md](transport.md), 3.7 Order on a
  connection, and the re-check). It keeps the space only when it takes
  both events together; otherwise it stays out until it pairs again. A
  device admitted "from now on" has its history floor move to the new
  grant, so what was written between the two grants is no longer its to
  read. A guest takes the offer's session and its `expires_at`. A device
  that has written in the space loses nothing when its events have reached
  the approver, which then refuses. One whose events have not, as one that
  wrote only through a peer the approver has not synced with, shows the
  approver no event and so looks as if it took nothing: what it signed
  concurrently with its removal is refused ([roster.md](roster.md), 3.10
  The write rule). Closing this needs a proof of possession for a space,
  which is a change of the protocol.
  A person's new device still signs its possession proof, which binds its
  keys to the person and to the approver as adder; a device ID binds
  neither ([identity.md](identity.md), "The possession statement").
- **A Cancel in flight.** Reading while the person compares (section
  3.2) stops an approver from signing for a joiner whose person has
  answered no, except when J's Cancel reaches I only after I's last look.
  I has then signed the grant or the `add` and sent the Result, or, on
  a nearby connection, read the Cancel before it sent one; J, having
  forgotten the request, accepts none. I removes a device joiner of a
  space that took nothing of the grant, as section 3.2, "A Cancel
  after the Result", says; otherwise the device stays in the roster, or
  in the person's list, and holds nothing of the space or the person, and
  I's ending, `AlreadyMember` or `AlreadyListed`, says so. On
  a nearby connection I reads on after its Result until J closes the
  connection (sections 3.4 and 3.7), so it reads that Cancel. Through an
  exchange mailbox I reads nothing after its Result: it learns of a
  Cancel that reached the mailbox first by the peer's refusal of the
  Result, and of none that comes after it, which the peer accepts while I
  ends as for an admission J took, the grant standing. A device joiner of
  a space whose grant stands is admitted again as section 3.2, "A device
  in the roster already", says, and a device in a person's list is
  revoked as any other; its keys are added to that list at most once
  ([identity.md](identity.md), `AlreadyListed`), so it joins that person
  again only with new keys.
- **An approver that stops after the `add`.** I stores the `add`, then
  signs the deliveries that reach J in each of the person's spaces, then
  sends the Result (section 3.4). An I that stops between the two, as
  when its application drops the exchange or its process ends, sends no
  Result, so J holds nothing of the person, and leaves the `add` standing
  with no delivery for J in those spaces. A member of each space that
  holds the new list events publishes them there and delivers the space
  to J ([identity.md](identity.md), "Other spaces"), I itself among them
  once it runs again, and J's keys are revoked as any other. The deadline
  never cuts I off there (section 3.4).
- **Who can send a Cancel.** A Cancel is the version, the type and the
  request, with nothing that authenticates it. On a nearby connection
  only the other end of the connection, whose channel the code binds, can
  send one. At an exchange mailbox anyone who knows the request ID can:
  the other side, the peer, or whoever saw the QR code's text, which
  carries it. Such a Cancel can only end the exchange: a side that reads
  it while its person compares, or at I's last look, signs nothing, and
  one that reaches the mailbox after I's last look and before the Result
  makes I remove a grant whose taking I's log does not show, as for J's
  own. It never makes either side sign or accept anything, nor remove a
  device whose taking of its grant I's log shows. What is left is a peer
  that answers falsely: one that delivers the Result to J and yet answers
  I's put of it with `cancelled` makes I remove a device that is taking
  the grant, before its log shows it; what that device signs concurrently
  with the removal is refused ([roster.md](roster.md), 3.10 The write
  rule), and it is admitted again only by a new exchange.
- **The time a person takes.** On a nearby connection, a side that sends
  a Cancel keeps the connection open a few seconds at most for the other
  to read it. A side that does not read while its person compares sees
  that Cancel only if its person answers within those seconds, and the
  connection's close after them; either way the exchange ends. An I that
  does not read signs on a yes before it learns of the close, and its
  Result goes nowhere, as in the previous items; a J that does not read
  never accepts a Result its host did not send. The pairing's deadline,
  `pairing_deadline`, bounds the time the persons take on a nearby
  connection: an I whose person has not answered by then closes the
  connection, and so does an I whose J has not closed it by then after
  I's Result and, for a person's new device, after I's stream ends
  (section 3.4); a J whose person still compares reads the close as the
  end of the exchange. For a space it bounds the whole exchange.
- **Leaving depends on administering devices.** Until one removes the
  leaver, members keep wrapping new keys for it, and only its own honest
  client stops after its request.
- **A leave acknowledgement is signed.** Its request ID is no secret of
  the leaver and the administering devices: a request sent as an ephemeral
  message is sealed under the space's content state, so every member that
  receives or relays it reads the ID. An unsigned acknowledgement would let
  such a member stop the leaver's hand-overs and deposits and have it told
  that its request was acted on while it stays a member. The leaver takes
  one only from a device it sealed the request to, verified by that
  device's signature, so [crypto.md](crypto.md)'s rule that a mailbox
  item's body is signed on its own holds for it too. An administering
  device can still answer falsely, as it can decline to act: a leaver told
  that its request was acted on that is not removed sees it only in its
  roster, and may ask again. The leaver takes an acknowledgement only from
  a device its merged roster holds at `administer`, or as the author of
  the removal of the request's member (section 3.17, "An acknowledgement
  at the leaver", step 5), so a device lowered from `administer` before it
  removed anyone cannot stop a leaver's hand-overs. A leaver that no longer
  follows the space, or has not yet received the event that lowered the
  signer, cannot tell, and takes the acknowledgement of a device lowered
  in a roster it does not hold.
- **A decliner trusts the devices it sealed to.** A device that declined
  a held space (section 3.10, "A declined welcome") holds no roster of it
  once it forgot it, so it takes an acknowledgement from any device its
  requests were sealed to, by the list of devices and keys its `declined`
  record keeps: the administering devices of the roster it held when it
  declined. A device lowered from `administer` since, or one that never
  removed the member, can so confirm a decline that did not happen. The
  cost is a decline shown confirmed while the member is still granted:
  members go on wrapping keys for it, as for a leaver no one removed; the
  welcome of the same grant still costs no fetch, by the forgotten list;
  and a new grant's welcome is held again. A device outside that list
  confirms nothing, and a decline whose requests no one acknowledges ends
  unconfirmed after 30 days, so the application is never told that a
  decline it cannot verify was confirmed by a device it did not seal to.
- **A decline looks like any leave, but for an administering device's.**
  Its requests are ordinary leave requests, signed by the member from the
  roster it was granted under and carried as any leaver's: the
  administering devices, the members and the peers see a member that left
  by request and its removal, and nothing that tells a decline from a
  leave. The one exception is a request whose member is a device at
  `administer`: a member that leaves never sends one, since such a device
  leaves by lowering itself (section 3.17), so the administering devices
  that open it can tell that the device declined the space. The removal
  it causes is one administrator removing another, as any.
  A request for a person at `administer` tells nothing, since a device of
  the person's that is not itself at `administer` leaves so too.
- **A decliner dials the peers its welcome named.** A device that
  declined a space it never accepted deposits its requests at each peer
  the welcome named and collects its device mailbox there, on connections
  of its own, for up to 30 days or until the decline settles (section
  3.10, "A declined welcome"). Whoever signed the welcome chose those
  peers, up to 8, and so can have a peer of its own learn the device's
  network address, when it declined and, by its collection, its device ID
  ([transport.md](transport.md), 3.12 What a peer learns of a device),
  though the device never accepted the space; ignoring the space instead
  dials no one. The deposits reveal to the peer only the recipient's
  mailbox address and ciphertext, as a leaver's do. A peer that takes the
  connection and never answers, or refuses each collection, costs the
  device no other work: it takes one of the 8 collections the device runs
  at once for all its declines, for at most 30 seconds, and is asked
  again after a wait that grows from a minute to an hour, so at most
  twice an hour once it has grown. A welcome's signer that names 8 such
  peers can so delay, for a while, the collections at the peers of the
  device's other declines, and so how soon those are confirmed, but not
  whether they are.
- **An administering decliner stays an administering device until it is
  removed.** A device that declined a space it was granted at
  `administer` is still, in the others' rosters, an administering device
  of the space: leavers seal their requests to it, and it drops them,
  since it does not hold the space, so a leaver relies on the others; and
  when no other administering device has a rank of at least its own,
  nothing removes it and its decline ends unconfirmed.
- **Member connections carry requests, not authority.** A leave request
  handed over a member connection is the item a peer would hold, sealed to
  its addressee and signed by its leaver, and is checked as one collected
  from a mailbox; the connection adds nothing to it. A device takes a
  leave request put only from its signing device and an acknowledgement
  only from its signing device, and at most 64 such puts in any minute of
  one connection ([transport.md](transport.md), "Over a member
  connection"): each costs at most two opens, as a welcome and then as an
  item, and at most one signature check, and past 64 in a minute one open.
  An answer to a request whose member is out already costs an
  administering device a signature, a seal and a deposit at each peer, so
  it makes one only for a device that could have asked for that member,
  and at most 4 for one member in a run (section 3.17, "The answer"). A
  request whose signer's keys it lacks counts against the bound of section
  3.17, 64 kept, 16 for one space, each for 10 minutes, as any does, so
  junk from one member pushes out none of another space's requests and a
  genuine request taken later is kept. A replayed request is taken as
  nothing new, and one signed before a re-grant is `Stale`.
- **Leaving reaches the peers a welcome named.** A leaver deposits its
  request at every peer of the space it knows (section 3.17, "How the
  leaver sends"), the peer hints of the welcome it was admitted by among
  them, and attempts each again for up to 30 days. Whoever signed that
  welcome chose those peers, up to 8, and so can have a peer of its own
  learn the leaver's network address and when it left. The item reveals
  to the peer only the recipient's mailbox address and ciphertext, as a
  welcome deposit does.
- **One device takes its person out.** Any one device that signs for a
  person (section 3.17, step 6) can have the person removed from a space.
  The person's other devices learn of it only as a removal, and only a
  new grant of the person, or of each device, restores them.
- **What a decline notice shows.** A notice is sealed under the personal
  space's keys and is read only by members of that space, which a client
  grants to no one but the person and the person's own devices: no other
  member of the declined space, and no granter, learns that the person
  declined, nor on which device. A peer that hosts the personal space
  stores one more unit there, from the declining device, of a notice's
  size, and learns only what any unit tells it: its author, its time and
  its size. A peer that also takes the decline's leave requests in that
  device's mailbox, or that hosts the declined space, can put the two
  together by time; it learns nothing it could not from a leave request
  that follows any write in the personal space. A device's other devices
  learn, as they would on any of its devices, which space it declined and
  when.
- **A notice is as fresh as the receiver's list.** A device takes a notice
  of a signer its person's list vouches for as it holds that list: a device
  removed from the person, whose revocation the receiver has not taken
  yet, can still make the person's other devices forget a held space,
  under the grants of the person that space's roster holds. What it can
  cause is what the person's own answer would: the space goes on the
  forgotten list, nothing is signed or sent for it, and the application
  takes it off the list as any forgotten space. A notice never names
  another person's space at a device of a different person (`WrongPerson`)
  and never touches a space the receiver keeps.
- **A notice speaks only for the person.** Keys 3 and 4 are whatever the
  signing device wrote: a compromised device of the person, or one whose
  revocation the receiver has not taken, can name any event, a grant of
  the receiving device's own device member included, which it can read in
  any space it shares. For a space the receiver holds, the receiver checks
  the names against the roster: it forgets the space only when the roster
  grants its device member nothing and grants its person only grants the
  notice names, so a notice never takes away a space the device holds
  under a grant of its own. For a space the receiver does not hold, it
  cannot check them, and the entry the notice makes is marked: its first
  welcome is fetched and checked, and rests on the entry only when the
  roster grants the device member nothing and the person's most senior
  grant in force is the entry's. A grant of the device's own device member
  is therefore never held out by a notice, at the cost of one fetch of
  the first welcome after each notice.
- **A device of the person can fill the marked entries.** Any device the
  receiver's list vouches for can write notices for spaces of its choosing,
  each of which makes a marked entry at every other device of the person
  that holds welcomes. Marked entries are bounded apart, at 256, the oldest
  out first, and never take out an entry the device made itself, so such a
  flood evicts only other marked entries: the welcomes those would have
  held out are held again, which costs the person an answer on this
  device, never a space and never a forgotten space of its own.
- **A notice acts once.** A notice's ID and `expires_at` are signed. The
  receiver keeps the ID of each notice it took until `expires_at` passes on
  its wall clock, and refuses the notice after that as `Expired`, so a
  notice carried again, by a peer that serves the personal space's units
  again or by any device of the person, is `Replayed` or `Expired`, never
  taken twice; and a notice that is taken names only the grants it names,
  so a welcome of a new grant, and a space held again after the
  application took it off the forgotten list, stay held. Once a record is
  deleted, any wall-clock reading at or before the notice's `expires_at`
  lets the notice be taken again, as [overview.md](overview.md), 6.6,
  allows for any instant exchanged: a record goes only once the wall
  clock is past `expires_at` and the timeline has counted more than 30
  days and 60 seconds since the notice was taken, so a wall clock set
  ahead while the device runs deletes nothing early, but a device that
  starts with its wall clock far ahead counts that jump on its timeline
  too ([overview.md](overview.md), 6.3) and deletes every record; started
  again with a correct clock, it takes again each notice still within
  its 30 days that the personal space carries, and forgets a space held
  since under the grants those name. With 4,096 records kept the
  receiver takes no further notice and holds those spaces until the
  person answers on it, which costs the person an answer, never a space.
- **Notices accumulate in the personal space.** Each decline of a space
  held under a grant of the person leaves one `frasil:welcome-declined`
  unit in the person's personal space, about 4 KB for a notice of one
  grant, kept there as any unit is; no state of the system stream carries
  it ([units.md](units.md), 2.12), so nothing replaces it. Every device of
  the person reads every such unit it holds each time it opens, and
  verifies the signature of each that is neither taken nor past its
  `expires_at`. A person who declines often pays for it in the personal
  space's size and in each device's opening time.
- **A member of another space** (section 3.16) is admitted on the trust
  of the known space's roster alone: any administrator of the known space
  could have put the device ID there. A granter that admits a known
  space's members to its own space gives that space's administrators the
  power to choose whom it admits, and a removal there does not reach the
  grant here.
- **A welcome is sealed, not signed.** Any device that knows a device's
  public keys, as every member of a space it shares does, can seal it a
  welcome that names itself as approver, for any space. What the device
  follows on such a welcome it keeps only once its own resolution of the
  space admits it (section 3.10, "Taking a welcome"), and what one member
  connection can make it follow at once is bounded. A space the device
  forgot comes back only on an administrator's new grant (section 3.10,
  "The forgotten list"), so a device that shares a space with it cannot
  bring back, with the welcome it once handed over, a space its
  application dropped.
- **Forks a newcomer cannot see.** A newcomer judges a granted space's
  roster from its space events alone. If an author of that space forked
  only in units the newcomer never receives, the newcomer does not void
  that author's later roster events until it holds the evidence, unless the
  snapshot carries fork evidence for that log ([units.md](units.md)).

## 5. Test vectors

[admission.json](vectors/admission.json):

- `parameters`: ctx values, joiner and message types, lifetime, skew, sizes,
  and the leave request's content name and label.
- `transcript`: four exchanges with every intermediate value and message
  byte for byte: a person's new device through a mailbox, a guest nearby
  with a channel, a person joining a space, and a replacement; a code with a
  leading zero; one code with and without its channel; QR codes, three
  refused.
- `new_device`: ctx `0x01` end to end: the possession proof over the person
  ID for the approver, the `add`, the Result, and the new device's
  checks (accepted; `WrongApprover`, `WrongPerson`, `NotFollowing`,
  `WrongMember`); the same exchange over a direct connection, with its
  channel and code, a Welcome after the Result, and the new device's
  checks of it (accepted; `WrongApprover`; `Decrypt`).
- `negative`: the approver's refusals (`Expired`, a 961-second lifetime,
  `Replayed`, a wrong `ctx`, an envelope of version 2, `TooLarge`, a Cancel
  with a body, another display and other keys as `CommitmentMismatch`, a
  second Reveal, a Reveal past expiry); what the joiner ignores; seven
  refused offers.
- `exchange_mailbox`: an exchange mailbox's address; one exchange through a
  peer, step by step (stored, `MailboxInUse`, `OutOfOrder`, `Duplicate`,
  `Expired`, `UnknownMailbox`, a Join refused); eleven Requests in a minute,
  the last `RateLimited`; a 961-second lifetime.
- `setup`: the setup code, text, tag and announced name, the Hello, the
  fields, the MAC and the Offer; the outcomes (accepted, `SetupMismatch`,
  `BadMac` for a wrong MAC and another channel, bound, `Provisioned`);
  refused texts; a peer refusing a Hello.
- `welcome`: a guest's admitting event with its own wrap, the Result and a
  sealed welcome; the joiner's checks (accepted; `WrongApprover`,
  `WrongSpace`, `NotFollowing`, `OfferMismatch` twice); refused welcomes.
- `top_up`: the body keys a snapshot carries; a delivery, a rotation and a
  delivery under that rotation, each concurrent with an admission, held
  until its body key is topped up, then valid; the writers' rank for the
  first delivery's top-up. [units.json](vectors/units.json)'s
  `handed_body_keys` gives a unit's top-up.
- `lookup`: a signed prompt; the person's device's answers (a Join for a
  co-member, the code exchange for anyone else, `BadSignature`,
  `NotCommitted`); a Join.
- `access_request`: a signed request and its checks (accepted;
  `NoHybridKey`, `BadSignature`, two `Malformed`).
- `welcome_request`: a signed welcome request, with the requesting
  device's seeds, and its checks: a welcome for a member, ignored for a
  device that is no member, `NoHybridKey`, `BadSignature` for a signature
  over another request, `UnsupportedVersion`, and `Malformed` for a
  changed reason and for a reason it does not know.
- `readmission`: section 3.2, "A device in the roster already", steps 1
  to 4, for a device joiner, from its state in the roster and the offer:
  `SelfGrant`, a first grant, step 5 to decide (the same offer, the same
  capabilities and label, a guest under another session), and
  `AlreadyMember` for another level, history, capabilities, label or
  kind, two grants in force, a change after the grant, a checkpoint
  record's entry, `via` lookup or none, and `administer`.
- `leave_requests` (sections 2.13 and 3.17): a signed request; two
  administering devices' decisions, ranks and delays; refused requests
  (`NotTheMember`, `Stale`, `BadSignature`, `WrongSpace`); the removal and
  the roster after it; `step_8`, a request for an administrator, which a
  device of an equal rank acts on alone among the candidates and one of a
  lower rank refuses with `HigherRank`; and `person`, a request for a
  person signed by a device on its list, which every administering device
  acts on, and one signed by a device off the list, `NotTheMember`.
- `leave_done` (sections 2.13 and 3.17, "The answer" and "An
  acknowledgement at the leaver"): an acknowledgement, signed and sealed
  to the leaver's device as a mailbox item, with the seeds that open and
  verify it; the administering devices' answers: to the request whose
  removal it signs, to a request for a member already removed, and none
  to requests refused as `Stale`, `HigherRank` and `NotTheMember`, nor to
  one whose grants its log does not hold, nor to one for the removed
  member signed by another device; two administrators lowered to `write`
  after the removal; and the leaver's checks: acted on, from an
  administering device and from the lowered device that removed the
  member, `UnknownRequest` for an unknown request ID, for one acted on
  already and for a device the request was not sealed to,
  `BadSignature`, `NoHybridKey`, `UnsupportedVersion`, `Malformed`, and
  `NotAnAdministrator` from the lowered device that removed no one.
- `declined_done` (section 3.10, "A declined welcome", and section 3.17,
  "At a decliner"): a decline's two requests, for the device member and
  for the person, signed from the held space and sealed to its two
  administering devices; the decliner's checks with its `declined` record
  standing for its roster: confirmed from either device the requests were
  sealed to, from one that no roster lists at `administer` any longer
  included; `UnknownRequest` for an unknown request ID, for a request
  acknowledged already, for a settled decline and for a device the
  requests were not sealed to; `NoHybridKey` for a device the record lists
  with keys that do not hash to its ID; `BadSignature`; and the decline
  confirmed once both requests are acknowledged.
- `decline_notice` (sections 2.13 and 3.10, "The person's other
  devices"): a person's notice, signed by one of its two devices, with the
  person's list; the other device's checks, in order: taken; skipped, its
  own; `Malformed` for a senior grant that is not among key 3's, for
  grants out of order, for no grant and for 65; `UnsupportedVersion`;
  `WrongPerson`; `UntrustedSigner` for a device off the person's list, for
  one the list revoked and for one it adds that waits; `BadSignature`;
  `Malformed` for an `expires_at` past the wall clock's bound, `Expired`
  for one passed and `Expired` at a device that knows no wall clock; and
  `Replayed` for the same notice again; then what a taken notice does to
  the space at the device, each case with the grants and senior grant
  its notice names: nothing to a space it keeps; forgetting a space held
  under the person's grants alone; nothing to one held under a grant of
  the device too, to one held under a grant of the person the notice does
  not name, and to one held under the device's own grant alone that the
  notice names, alone or beside the person's; putting a space it does not
  follow on the forgotten list with the senior grant, marked; nothing to
  an entry the device made itself, whether it names the senior grant or
  not, and to an entry a notice made that names it; replacing an entry a
  notice made under another grant; and nothing at a device whose policy
  keeps every welcome, or that expects the space. No case gives
  `NoHybridKey`: every add a list places carries keys that give the
  member's device ID, or is refused `NotCommitted`
  ([identity.md](identity.md)), so step 5 fails only in an implementation
  that holds a member without its keys.
