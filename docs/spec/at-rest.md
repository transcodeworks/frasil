# At rest
Protocol 1. Vectors: [at-rest.json](vectors/at-rest.json).

This document specifies what a Frasil client keeps on its device and how it
is sealed: the sealed device keys, the store of sealed records and its
tables, the rules for committing, restore detection, keys for the
application's own data, objects the application holds in place of their
sealed chunks, which stored objects the device may drop to stay within a
budget, and what is never written. It depends on
[overview.md](overview.md) for conventions and the timeline,
[crypto.md](crypto.md) for primitives and labels, [events.md](events.md)
for logs and chains, [identity.md](identity.md) for the person ID and a
passkey's unlock key, and [units.md](units.md) for objects.

## 1. Overview

- **Everything Frasil writes on a device for its own use is sealed:** keys,
  events, objects, the outbox, acknowledgements, caches and counters, under
  one chain of keys:

  ```text
  unlock key (kind 1, a passkey's; kind 2, another source's)
    └── sealed device keys: the three seeds and the store secret s
          ├── seal_key(s), tag_key(s)         device-wide records, scope tags, the mark
          └── log key L, one per log
                └── seal_key(L), tag_key(L)   the log's records, item tags
  ```

- **An application MAY hold a space's objects itself** on a device, in
  place of their sealed chunks (section 2.8): the plaintext is the
  application's own file, and Frasil keeps the object's header and one
  `held` record, and seals the chunks again from the plaintext when it
  serves them. Units stay sealed: a unit's signature covers its sealed
  envelope, so its stored form is its only form.
- **Only the device produces a record that it opens,** and a record opens
  only at its own address, so a result the device kept, such as "this
  event's signature verified", can be trusted when read back.
- **A restored device does not fork its chain.** It detects a restore where
  the platform gives a place no backup restores, and syncs each log before
  it signs there.
- **A space is forgotten for good** by deleting one record, its log key.
- **What the application keeps is its own:** its database, rendered
  documents, an adapter's caches, indexes, exports, logs. Frasil derives
  keys for it (section 2.7) and protects nothing else of it.
- A store is read only by the device that wrote it. Data moves to another
  device by sync, never by copying a store.

## 2. Formats

### 2.1 What the application provides

| Interface | Holds | Requirement |
|---|---|---|
| A place for the sealed device keys | one 235-byte blob | durable |
| The unlock key of kind 2 | 32 bytes of high entropy | from a keychain, a secure element or a hardware token; never a password; never stored in the clear beside the sealed device keys |
| The store | addresses to records | `get(address)`; `scan(prefix)` in address order; `commit(puts, deletes)`, atomic, its deletes applied before its puts, and durable when it returns; optionally with a precondition (section 3.3) |
| The device-bound slot, if any | the 65-byte mark | `read()` and `write(bytes)`, durable, in a place no backup restores (section 3.5) |
| An object provider, if any | the plaintexts of held objects | `stat(token)`, `open(token)`, `create(space ID, object ID, size, hint)` and `forget(token)` (section 2.8) |

A put replaces whatever its address held, so an address holds one record
at most, and a record written twice is that record. A read, `get` or
`scan`, sees every commit that returned before it began. A client relies
on both: the next `seq` comes from the head it reads, and an event retried
is the same record at the same address.

The store holds only Frasil's records, and Frasil writes nothing else. A
held object's plaintext is the application's, where its provider keeps it.

### 2.2 Sealed device keys

```text
offset  length  field
0       1       version = 0x01
1       1       key kind: 0x01 or 0x02
2       32      device ID ([crypto.md](crypto.md), "A device's keys")
34      32      person ID, or 32 zero bytes for a device member
66      24      nonce, random
90      145     XChaCha20-Poly1305 ciphertext and tag                  235 bytes

aad         = "frasil/sealed-device-keys/v1" || blob[0..66]
sealing key = kind 1: the unlock key a passkey derives for the person, as it is;
                      never with a zero person ID
              kind 2: HKDF("frasil/unlock-key/v1", unlock key, "frasil/sealed-device-keys/v1")

plaintext   = 0x01 (layout version) || identity seed (32) || X-Wing seed (32)
              || ML-DSA-65 seed (32) || store secret (32)                       129 bytes
```

- A kind 1 key is the passkey's unlock key ([identity.md](identity.md)),
  derived for this purpose alone and used as it is. A kind
  2 key comes from the application and may serve elsewhere, so Frasil
  derives the sealing key from it and uses the key itself for nothing.
- A device draws all four secrets from its random source when its keys are
  made ([crypto.md](crypto.md)); the store secret is drawn even where test
  fixtures derive the other seeds. The store secret never changes while the
  device exists.
- Re-sealing, under a new passkey or kind 2 key, makes a new blob with a
  new nonce; the keys inside never change.
- The device's continuity key derives from its identity seed
  ([crypto.md](crypto.md), "Key sets"), so the plaintext holds nothing for
  it, and every blob of this layout gives one.

### 2.3 Keys, addresses and records

```text
seal_key(K)         = HKDF(none, K, "frasil/at-rest/seal-key/v1")
tag_key(K)          = HKDF(none, K, "frasil/at-rest/tag-key/v1")
app_key(K, purpose) = HKDF(none, K, "frasil/at-rest/app-key/v1" || field(purpose))

address   = scope_tag (16) || u8(table) || item_tag (16)                  33 bytes
scope_tag = 16 zero bytes                                           for a device-wide table
          = HMAC(tag_key(s), "frasil/at-rest/scope/v1" || log ID)[0..16]  for a log's table
item_tag  = HMAC(tag_key(K), "frasil/at-rest/item/v1" || u8(table) || field(item))[0..16]

record    = u8(1) || nonce (24) || XChaCha20-Poly1305(seal_key(K), nonce, plaintext, aad)
plaintext = field(item) || value
aad       = "frasil/at-rest/record/v1" || u8(1) || address
```

- `K` is the store secret `s` for a device-wide table, and the log's key
  `L` otherwise. A log key is 32 random bytes, drawn when the device first
  keeps anything of a log, a space's or a person's list, and kept in its
  `log` record. A seal key only seals and a tag key only tags.
- The **item** is what a record is about: an event ID, an object part, a
  key's name. It never appears in an address in the clear. It is inside the
  record, so a scan of a table yields each record's item.
- The scope comes first, so a log's records share a 16-byte prefix and
  deleting a log is one range. The scope tag is under `s`, so the device
  finds a log's prefix without its log key.
- The nonce is new at every seal. Because the address is associated data, a
  record moved to another address, table, log or item does not open. A
  record is 45 bytes plus its item plus its value, and at most an event's
  limit ([events.md](events.md)) plus its item and 45 bytes.

### 2.4 Tables

| Code | Table | Scope | Item | Value |
|---|---|---|---|---|
| `0x00` | `head` | device | empty | section 2.5 |
| `0x01` | `log` | device | log ID (32) | `u8(log kind) \|\| L (32)`: kind 1 a space, 2 a device list, 3 a space this device follows only to check a welcome ([admission.md](admission.md), "Taking a welcome"), 4 a space whose welcome's checks passed that this device holds for its application ([admission.md](admission.md), "A welcome held for the application") |
| `0x02` | `timeline` | device | empty | the last kept reading ([overview.md](overview.md), section 6.3) |
| `0x03` | `epoch` | The device starts its next run at an epoch it already used, or one below it (section 3.3). A receiver that accepted a higher epoch of the device refuses everything it sends in this run as `Replayed`. One that accepted the same epoch refuses its ephemeral slot values, and its ephemeral messages but those within the 64-counter window it never accepted, until the device's counter passes the highest it accepted ([ext-ephemeral.md](ext-ephemeral.md), section 3.2). Each later start uses one more, so the loss ends once the device is past the highest epoch it used. Nonces stay random, so nothing is sealed twice under one nonce. | `Replayed` at receivers; nothing at the device |
| `0x04` | `next_endpoint` | device | empty | 32 bytes: the seed of the member endpoint key this device announced as its next ([ext-next-endpoints.md](ext-next-endpoints.md)) |
| `0x05` | `deposit_keys` | device | the peer's ID (32) | `{1: seen, 2: latest, 3: 1, 4: paused}`, keys 1 and 2 present: what the device keeps of a peer's deposit keys ([ext-deposit-tokens.md](ext-deposit-tokens.md), 3.2): the issuing keys it has seen there, each `[key ID (32), first sight]`, the first sight a timeline's `T`, oldest first, the newest 1 to 64; its latest key list, 1 or 2 entries `[key ID (32), public key (32), role]` with exactly one of role 1 and no key ID twice, as `TokenKeys` key 2 carries it; `1` once the peer is `KeyInconsistent`; the reading at which the peer answered a draw `allowance_exhausted` (3.11) |
| `0x06` | `token` | device | the peer's ID (32) `\|\|` the token's nonce (32) | the token, 129 bytes, version 1, whose nonce is the item's: an unspent deposit token of that peer ([ext-deposit-tokens.md](ext-deposit-tokens.md), 3.5) |
| `0x07` | `deposit` | device | a deposit ID: 16 random bytes | `{1: peer, 2: address, 3: item, 4: first, 5: attempts, 6: next, 7: token}`, keys 1 to 6 present: a deposit in a device mailbox that the peer has not accepted yet ([transport.md](transport.md), "A sender keeps what was refused"): the origin of the peer, a text of 1 to 512 bytes; the mailbox's address (32); the item, 1 to 262,144 bytes; the reading of the first attempt; the attempts refused or unanswered so far; the timeline's `T` before which the device does not try again; and, once the device sent it with one, the token, 129 bytes, that pays for it ([ext-deposit-tokens.md](ext-deposit-tokens.md), 3.6) |
| `0x08` | `forgotten` | device | space ID (32) | `{1: grants, 2: since, 3: welcomed, 5: 1}`, keys 1 and 2 present: a space this device forgot by its own choice while its roster granted it, on its forgotten list ([admission.md](admission.md), "Welcomes", "The forgotten list"): the grants by which the roster reached the device then, the most senior grant in force of its device and of its person, 1 or 2 event IDs (32), strictly ascending; the timeline's `T` at which it forgot the space; the events named by welcomes found to rest on those grants, 1 to 16 event IDs (32), oldest first, none twice and none among key 1, absent when there are none; key 5, `1`, present only for an entry a decline notice made for a space the device did not hold, which no welcome has confirmed yet ([admission.md](admission.md), "The person's other devices"), and then key 1 names one grant, the notice's key 4, and key 3 is absent |
| `0x09` | `expected` | device | space ID (32) | `{1: since}`: a space the application expects, whose welcome this device keeps rather than holds ([admission.md](admission.md), "A welcome held for the application"): the timeline's `T` at which the application last named it |
| `0x0a` | `declined` | device | space ID (32) | `{1: requests, 2: grants, 3: devices, 4: since, 5: settled, 6: peers}`, keys 1, 2 and 4 present, key 3 present exactly when key 5 is absent, and key 6 only when key 5 is absent: a held space this device declined ([admission.md](admission.md), "A declined welcome"): the leave requests it signed, 1 or 2 entries `[request ID (16), member, items]`, strictly ascending by request ID, no member twice, each member `[type, ID]` as a `leave` record's key 4 names it and its items 0 to 64 entries `[device ID (32), item]` as a `leave` record's key 1 holds them, each device among key 3's; a request whose acknowledgement was taken keeps no item, and while key 5 is absent at least one request keeps items, and once it is present none; the grants the requests named, 1 to 64 event IDs (32), strictly ascending; the administering devices the items are sealed to, 1 to 64 entries `[device ID (32), Ed25519 key (32), ML-DSA-65 key (1,952), X-Wing key (1,216)]`, strictly ascending by device ID ([crypto.md](crypto.md), "A device's keys"); the timeline's `T` at which it declined; once the decline settled, `[outcome, T]`: outcome 1, confirmed, or 2, unconfirmed, and the timeline's `T` at which it settled; the peers it keeps deposits at and collects its device mailbox at while the decline is pending, 1 to 8 texts of 1 to 512 bytes each, as a `peers` record's key 1 holds them, absent when it keeps a deposit at no peer |
| `0x0b` | `notice` | device | notice ID (16) | `{1: space, 2: grants, 3: since, 4: expires_at, 5: did}`, keys 1 to 4 present: a decline notice this device took ([admission.md](admission.md), "The person's other devices"): the space ID (32) it names; the grants of the person it names, its key 3, 1 to 64 event IDs (32), strictly ascending; the timeline's `T` at which the device took it; its `expires_at`, a wall-clock instant in whole seconds; what taking it did, `1` when it forgot the held space and `2` when it put the space on the forgotten list, absent when it did nothing |
| `0x0c` | `key_set` | device | device ID (32) | `{1: seq, 2: statement, 3: prev, 4: continuity key, 5: conflicts}`, keys 1, 2 and 4 present, key 3 exactly when key 1 is above 1: this device's pin of that device's key-set statements, its own included ([crypto.md](crypto.md), "Key-set pins"): the pinned statement's `seq`, at least 1; its statement ID (32); its `prev` (32); the 32 bytes of its entry of code 4, the SHA-256 of the continuity key it binds; and, when present, the first valid statements of that device that contradicted the pin, in the order found: an array of 1 to 8 entries, each `[seq, statement ID (32), space ID (32)]` with `seq` at least 1, no statement ID twice |
| `0x10` | `event` | log | event ID (32) | section 2.5 |
| `0x11` | `object` | log | object ID (32) `\|\| u32be(part)` | part 0: the object's header; part `i` ≥ 1: chunk `i − 1`, as received, at most 1,048,576 bytes ([units.md](units.md)) |
| `0x12` | `key` | log | `u8(key kind) \|\| name` | section 2.5 |
| `0x13` | `outbox` | log | author (32) `\|\| u64be(seq)` | the ID (32) of an event this device signed that is not yet durable ([units.md](units.md)) |
| `0x14` | `ack` | log | the peer's ID (32) | 1 to 256 event IDs, strictly ascending: the heads that peer last acknowledged |
| `0x15` | `listing` | log | the peer's ID (32) | `{1: bytes, 2: T}`: a cache of the `StreamHeads` a peer served, and when |
| `0x16` | `state` | log | empty | `{1: base heads, 2: base stubs, 3: last completed sync, 4: left, 5: personal, 6: claiming, 7: kept checkpoint, 8: expressed again, 9: erasing, 10: fetches from peers}`, at least one key, key 9 only alone: the log's base ([units.md](units.md)), whose stub list loses a stub in the commit that stores the unit that takes its place ([units.md](units.md), 3.9 "A base", "Entitled to the past"); the event ID (32) of the kept checkpoint of a log whose frame before it this device forgot ([roster.md](roster.md), section 3.15.6); the sync of [ext-guests.md](ext-guests.md)'s online-only policy; the grants the leave requests this device sent in the log named, 1 to 64 event IDs, strictly ascending ([admission.md](admission.md), "Leave requests"); `1` in the person's personal space ([identity.md](identity.md)), once this device founded it, recovered into it, or was told by its application which space it is, and holds that space as one that grants the person and nobody but the person's devices, founded by the person's first device; the invite entry, bytes(32), of a claim this device began in the log and has not signed ([ext-invite-links.md](ext-invite-links.md)); the incarnations this device expressed again, 1 or more pairs `[stream (bytes 16), incarnation (unsigned, at least 1)]`, strictly ascending by stream then incarnation, absent when there are none: each a Loro incarnation of this device's own ([adapter-loro.md](adapter-loro.md), section 2.2, key 3) whose operations it wrote again under a later one, a lent handle's or one whose edits waited on a refused unit ([adapter-loro.md](adapter-loro.md), section 3.3, "Written again"), and whose refused units it therefore does not re-submit ([units.md](units.md), "Re-submission"); in the residue of this device's own erasure, the administering devices of its view at the drop, 1 to 64 pairs `[device ID (bytes 32), X-Wing key (bytes 1,216)]`, strictly ascending by device ID, to which it sends a welcome request ([peers.md](peers.md), "A device's own erasure"); `1` while this device follows the space by a route that fetches it from peers and has not read the mark in its genesis, so that it presents the space to them again after a restart ([ext-unhosted-spaces.md](ext-unhosted-spaces.md), "Before the genesis"), and says nothing once the mark is read |
| `0x17` | `pseudonym` | log | an administrator slot's reference ([peers.md](peers.md)) | `{1: token, 2: Ed25519 seed, 3: ML-DSA-65 seed}`, bytes(32) each; 2 and 3 together; at least one key |
| `0x18` | `invite` | log | invite entry (32) | `space ID (32) \|\| invite entry (32) \|\| secret (32)`: an invite this device made ([ext-invite-links.md](ext-invite-links.md)) |
| `0x19` | `claim` | log | invite entry (32) | as `invite`: a link this device claimed |
| `0x1a` | `replay` | log | sender's device ID (32) | `u64be(epoch) \|\| u64be(counter) \|\| u64be(window)`: a sender's replay window ([ext-ephemeral.md](ext-ephemeral.md)), where `counter` is the highest counter accepted in `epoch` and bit `i` of `window`, from the least significant, is set when counter − `i` was accepted; optional |
| `0x1b` | `vouched` | log | device ID (32) | person ID (32): a list member of that person, rooted in an agent, that this device has decided `Vouched` in the space ([ext-recovery-agent.md](ext-recovery-agent.md)); deleted once the list member is no longer active |
| `0x1c` | `endpoint` | log | a member's device ID (32) | 1 to 1,024 bytes: the CBOR of the member ticket at which this device last reached that member in the space, never one only learned from another member ([transport.md](transport.md), "Reconnecting" and "Member addresses"); optional |
| `0x1d` | `held` | log | object ID (32) | `{1: token, 2: size, 3: stamp}`: the application's token for a held object's plaintext, 1 to 1,024 bytes; the plaintext's length, 0 to 2^40; the application's change stamp, 1 to 64 bytes (section 2.8) |
| `0x1e` | `peers` | log | empty | `{1: [peer hints], 2: home peer}`, at least one key: the always-on peers of the space this device knows, 1 to 8 texts of 1 to 512 bytes each, as a welcome's peer hints are ([admission.md](admission.md), "The welcome"), and the home peer of the library the space is attached to, a text of 1 to 512 bytes ([ext-libraries.md](ext-libraries.md), "The home peer"); optional |
| `0x1f` | `announced` | log | a member's device ID (32) | 32 bytes: the next member endpoint key that member announced in the space ([ext-next-endpoints.md](ext-next-endpoints.md)); kept only beside an `endpoint` record of the same member |
| `0x20` | `host` | log | 1 to 256 bytes | what a device that hosts the space as an always-on peer keeps ([peers.md](peers.md)) |
| `0x21` | `dropped` | log | event ID (32) | `{1: origin, 2: kind, 3: height, 4: gave}`, key 2 present exactly with origin 1, keys 3 and 4 only with origin 1: an event of the log that is in the past of its kept checkpoint and that this device does not hold (section 3.4, "Forgetting before a checkpoint"): origin 1, the device held it, whole or as a stub, and dropped it, with its envelope's kind and, in a space's log, when it is a parent of an event the log keeps of that past, its height, from 1 ([events.md](events.md), "Placement and order"), a unit it collected that reached it again after it forgot that past, or that it held late and dropped, included, with kind 4 ([roster.md](roster.md), section 3.15.6, "What a replica forgot"), and, in a space's log, what it gives an event that names it as a parent, as the device read it when it dropped it ([events.md](events.md), 3.11 Cuts, "A parent the replica dropped"): 0 to 4 event IDs, strictly ascending, its own ID alone when it is a checkpoint, the cuts it hands down otherwise, empty when it gives nothing, and absent where the device recorded nothing for it; origin 2, a peer answered `Missing` for it when the device fetched it as a parent, at a device that started from a checkpoint ([roster.md](roster.md), section 3.15.6) |
| `0x22` | `retention` | log | object ID (32) | `{1: state, 2: read, 3: keep}`, key 1 present, key 2 present exactly with state 2, key 3 only with state 3 and then the unsigned integer 1: how long this device keeps an object it stores as sealed chunks (section 2.9): state 1, kept until the application drops it; state 2, cached within the device's budget, with the timeline's `T` ([overview.md](overview.md), section 6.3) at which the device last read the object, rounded down to a multiple of 3,600; state 3, put by this device, and kept until an always-on peer holds it, with key 3 when the application asked to keep it after that too |
| `0x23` | `welcome` | log | the newcomer's device ID (32) | `{1: event, 2: welcome, 3: since, 4: deposited}`, keys 1 to 3 present: a welcome this device signed that waits to be handed over a member connection or deposited at a peer ([admission.md](admission.md), "Welcomes", "A welcome that waits"): the ID (32) of the event the entry waits on, the event the welcome names or the unit that publishes the snapshot of a welcome that answers a welcome request; the sealed welcome, 1 to 262,144 bytes, as a device mailbox item carries it ([admission.md](admission.md), "The welcome"); the timeline's `T` at which the device kept it; the peers it was deposited at in the newcomer's device mailbox, 1 to 64 entries `[origin, deposited, count]`, each an array of the peer's origin, 1 to 512 bytes of text as a `deposit` record names its peer, the timeline's `T` of the latest deposit there, and the number of deposits made there, 1 to 4, a deposit the peer refused for good included, strictly ascending by the origins' bytes, absent when there are none |
| `0x24` | `hold` | log | empty | `{1: since, 2: 1, 3: space}`, key 1 present, keys 2 and 3 never together: what this device keeps of a log of kind 4 ([admission.md](admission.md), "A welcome held for the application"): the timeline's `T` at which it held the space; `1` when the space was on the forgotten list as it was held; for a log along the grant path that a held space's snapshot carried, held with that space, the space's ID (32), not this log's |
| `0x25` | `leave` | log | a request ID (16) | `{1: items, 2: since, 3: 1, 4: member}`, keys 2 and 4 present and exactly one of keys 1 and 3: a leave request this device sent in the space ([admission.md](admission.md), 3.17 Leave requests, "How the leaver sends"): the items it keeps to hand over member connections, 1 to 64 entries `[device ID (32), item]`, strictly ascending by device ID, each an administering device and the request sealed to its device mailbox ([transport.md](transport.md), "The item seal"), 1,139 to 8,192 bytes; the timeline's `T` at which it kept them; `1` once the request is acted on ("When the items end"), when it keeps no item; the member the request names, `[type, ID]`, type 0 for this device's own device member or 1 for its person, with a 32-byte ID ([roster.md](roster.md)) |
| `0x26` | `key_set_written` | log | empty | `{1: seq}`: the `seq`, at least 1, of the latest key-set statement of this device that a unit it wrote in the log carries, so that it writes that statement there once ([crypto.md](crypto.md), 2.7 Key sets, "How often") |

- Every other code is `Malformed`. Device-wide tables appear only under 16
  zero bytes, and log tables only under a log's scope tag. An
  implementation that lacks the extension a table names never writes it.
- A **reading** is `{1: T, 2: run, 3: W}`, with key 3 absent when the wall
  clock was not known. A peer's ID is, for an always-on peer reached by
  its origin, the server binding's `channel` of that origin
  ([transport.md](transport.md), section 3.15), on either binding; for one
  the device dialed by an endpoint key it took from no discovery, that
  endpoint key ([transport.md](transport.md), section 3.12); and for a
  member, its device ID.
- A `key_set` record names a device by its device ID, under the store
  secret, as a `log` record names a log. The device puts it when a
  statement becomes that device's pin, and puts it again when another
  replaces it ([crypto.md](crypto.md), "Key-set pins"): in the commit that
  keeps the unit that carries the statement, or, when the statement's
  check waited on keys or the unit could not be opened yet, in the first
  commit after it passes; for its own statement, in the commit that holds
  the unit it writes. A statement
  that conflicts with the pin puts the record again with the conflict
  added to key 5, unless key 5 holds 8 conflicts or names that statement
  already. A pin or conflict found in a memory-only log (section 3.7, "A
  memory-only log") puts nothing: the record names no memory-only log's
  space, and the device puts the pin once a statement of the device
  reaches it in a log kept at rest, in that log's commit. The statement
  units a log holds that no record accounts for, as when the device kept
  them with no `key_set` record, are checked at the log's
  first need ([crypto.md](crypto.md), 3.11), and the records they call
  for are put in the commit that keeps that need's events, or in a commit
  of their own when the need is a question about a pin. No put deletes
  another record. A device pins only devices
  whose events it keeps, one record per device ID, so the table grows only
  with the devices that the logs it holds name ([roster.md](roster.md),
  "Strangers' events"), and it has no bound of its own. A record is
  deleted only when no log the device holds keeps an event of that device
  or a record naming it: after the device forgets a log (section 3.4), it
  deletes, in a commit of its own, each `key_set` record of which that is
  then true, and it deletes none at any other time. A restart between the two commits leaves records that the next
  forgetting deletes. A client that does not know the table leaves its
  records where they are: a client reads a table's records only by
  addresses that carry the table's code (section 2.3), so it opens no
  record of a table it does not know, and section 3.2 never runs on one.
- A `key_set_written` record is put in the commit that holds the unit
  that carries the statement, and again, with a higher `seq`, in the
  commit of a later statement's unit. Forgetting before a checkpoint
  (section 3.4) keeps it. It goes with the log's other records when the
  device forgets the log or drops it for its own erasure (section 3.4),
  so a device that holds the space again later writes its statement there
  once more. A memory-only log has none (section 3.7). A client that does
  not know the table never reads it, as for `key_set`, and deletes it with
  the rest of the log's scope when it forgets the log.
- An `invite` or `claim` record's space ID is the log's. A `pseudonym`
  record's token is kept from the grant until the enrolment is durable;
  its seeds are committed with the enrolment that names them.
- `object` parts are sealed again here so that a store shows no object ID
  and a former member's old keys open nothing in it.
- A `deposit_keys` record keeps the newest 64 issuing keys: one is seen
  at most once a day, and the rule of [ext-deposit-tokens.md](ext-deposit-tokens.md),
  3.2, reads the last two and the ones before them only to find one that
  returns. A `token` record is deleted in the commit that puts the
  `deposit` record that holds it, and that record is deleted once the peer
  has answered: a token is never in two records, and none is lost to a
  restart between sending it and the answer.
- A held object (section 2.8) has its part 0, the header, and its `held`
  record, and no other part. A device holds an object in one form only: a
  `held` record beside a part `i` ≥ 1 of the same object is `Malformed` on
  open, and the parts win.
- A `retention` record is about an object's sealed chunks. An object that
  has parts and no `retention` record is kept (section 2.9). A held object
  has none: one found beside a `held` record is not used.
- A `welcome` record holds the welcome sealed to the newcomer's X-Wing
  key, as a peer holds it: nothing in it opens without the newcomer's
  keys, and the device that kept it cannot open it again. The device puts
  the record of a grant's welcome in the commit that holds the grant, and
  that of any other welcome in a commit after the event the entry waits
  on; it puts a peer in key 4, or its new `T` and count there, in the
  commit that puts the `deposit` record of that peer's deposit, built
  from the welcome as it waits when that commit is made; it keeps the
  peer there when the peer refuses the deposit for good, and deletes the
  record when the welcome no longer waits, in the same commit as the
  `deposit` records of that welcome when it drops them. An attempt of a
  deposit that is under way when its record goes does not keep it again.
  It deposits the welcome at no peer key 4 cannot name: none whose
  origin is longer than 512 bytes, none past the first 64, and none whose
  count is 4 ([admission.md](admission.md), "A welcome that waits").
  A device keeps at most 4,096 `welcome` records and none for longer than
  `welcome_retention` ([overview.md](overview.md), "Every timer") past key
  3: when it starts, and before it hands a welcome over or deposits it, it
  deletes those past either bound, the oldest by key 3 first. A client
  that does not know the table leaves its records where they are, and they
  go with their log when it is forgotten.
- A `leave` record holds its items sealed to their administering devices,
  as a peer holds them: the device that kept them cannot open them again.
  The device puts the records of its requests in the space in the commit
  that puts the `state` record whose key 4 names their grants, and deletes
  the records of its earlier requests in the space in that commit. It puts
  a record again with key 3 and no key 1, and deletes the `deposit`
  records whose item is one of the record's, in one commit, when the
  request is acted on; it deletes a record that is not acted on once
  `mailbox_retention`, 30 days, has passed on its timeline since key 2,
  with those `deposit` records: when it opens, and before it hands an item
  over. It deletes every record of the space, in one commit with the
  `deposit` records whose item is one of theirs, once its merged roster
  holds its device member or its person under a grant their requests did
  not name ([admission.md](admission.md), 3.17 Leave requests, "When the
  items end"). It keeps items for at most 64 administering devices of a request,
  the first by device ID: a leaver of a space with more seals to the
  others too, but deposits their items only. A leave request's item is at
  most 8,192 bytes, which a request of 64 grants fits. A client that does
  not know the table leaves its records where they are, and they go with
  their log when it is forgotten.
- A `declined` record names the space by its ID, under the store
  secret, as a `forgotten` record does, and holds its items sealed to
  their administering devices, as a `leave` record does. The device puts
  it, with a `deposit` record of each item at each peer it keeps one for
  and the space's `forgotten` record, in one commit before the one that
  deletes the space's `log` record ([admission.md](admission.md), "A
  declined welcome"), and in that commit deletes the `declined` record it
  replaces, if any, and the `deposit` records whose item is one of that
  record's. It puts the record again without a request's items, in one
  commit with the deletion of the `deposit` records whose item is one of
  them, when an acknowledgement of the request is taken; and with key 5,
  no key 3, no key 6 and no item, in one commit with the deletion of every `deposit`
  record whose item is one of the record's, when the decline settles:
  confirmed once no request keeps items, or unconfirmed once
  `mailbox_retention`, 30 days, has passed on its timeline since key 4. It
  deletes the record, with those `deposit` records, when it takes the
  space up while the decline is pending, and once `mailbox_retention` has
  passed since key 5's `T`. It keeps at most 64: a record put while 64 are
  kept deletes, in its commit, the one whose key 5 is the oldest by `T`,
  then by item, and one is put while 64 are pending only in place of
  one of them. When it opens, it forgets a log of kind 4 whose space's
  record it keeps with no key 5, whose `hold` record's key 1 is not after
  key 4, and in whose roster, by the device's own resolution, each member
  by which it reaches the device, its device member and its person, has
  no grant in force that key 2 does not name, as a restart between the
  decline's commit and the forget leaves. A log of kind 4 held after the
  decline, or reached by a grant in force key 2 does not name, stays
  held: a `hold` record put while the space's record is kept with no key
  5 has a key 1 after its key 4, even in the same second. A space kept in
  memory only has its decline in memory only. A client that does not know the table
  leaves its records where they are.
- A `notice` record names the notice by its ID and holds the space's ID,
  under the store secret, as a `declined` record does. The device puts
  it in the commit that takes the notice ([admission.md](admission.md),
  "The person's other devices"), with the space's `forgotten` record
  when the notice puts or changes one, before the commit that deletes a
  held space's `log` record, and puts it whatever the space's own
  records are, a space kept in memory only included: the notice it
  names is at rest in the personal space already. Key 5 says what that
  commit did. The device deletes a record once it is spent, its wall
  clock past key 4 and its timeline more than 2,592,060 seconds past key
  3, as it opens and whenever it takes a notice, and keeps at most 4,096
  that are not spent. When it opens, it forgets a log of kind 4 whose
  space a record of key 5 `1` names and whose `hold` record's key 1 is not
  after the record's key 3, as a restart between the notice's commit and
  the forget leaves; a record without key 5 `1` forgets nothing. A `hold`
  record put while a `notice` record names its space has a key 1 after
  the latest such record's key 3, even in the same second. A client that
  does not know the table leaves its records where they are.
- A `forgotten` record names the space by its ID, under the store
  secret, as a `log` record does. The device puts it in a commit before
  the one that deletes the space's `log` record (section 3.4), and when
  it opens it deletes a `forgotten` record of a space whose `log` record
  it holds, but as kind 4, as one a restart between the two commits
  leaves, once it has forgotten each log of kind 3. It keeps at
  most 4,096 without key 5 and, apart from them, at most 256 with it: one
  put past either bound deletes the oldest of its own kind by key 2, then
  by item, in the same commit, so a record with key 5 never deletes one
  without it. A welcome that confirms a record with key 5 puts it again
  without it. A welcome that rests on the grants of key 1
  puts its event at the end of key 3, the oldest out past 16. The device
  deletes the record when it keeps the space again, follows it by a route
  of its own, or the application takes the space off the list; a space
  held for the application keeps it until the application accepts the
  space, in the commit that accepts it, or ignores it, when it is put
  again. A space
  kept in memory only (section 3.7) has no `forgotten` record: its entry
  is kept in memory.
- A log of kind 4 has a `hold` record, put in the commit that puts its
  `log` record as kind 4, which is the commit that would have kept the
  space and its carried logs as kind 1. The device puts each `log`
  record again as kind 1, with the same log key, and deletes the `hold`
  record, in one commit, when the application accepts the space; it
  forgets the logs (section 3.4) when the space is ignored or a route of
  its own takes it up. When it opens, the device holds each log of kind
  4 as it held it, with what its `hold` record says, and the logs whose
  key 3 names it with it; a log of kind 4 with no `hold` record, or whose
  key 3 names no log of kind 4 that has none, is held as a space of its
  own since the `T` at which the device opens; then each held space the
  device cannot show its application is forgotten ([admission.md](admission.md),
  "A welcome held for the application"), and so is each held space whose
  pending `declined` record says it was declined from that hold
  (`declined`, above), or whose `notice` record says a notice forgot it
  (`notice`, above). A space kept in
  memory only is never of kind 4: it is held in memory only.
- An `expected` record names the space by its ID, under the store
  secret, as a `log` record does. The device puts it, or puts it again
  with a new key 1, when the application names the space, and deletes it
  once a welcome keeps the space, the application accepts it, or a route
  of the device's own follows it. It keeps at most 4,096 and none for
  longer than `welcome_retention` ([overview.md](overview.md), "Every
  timer") past key 1: when it opens, and when it puts one, in the same
  commit, it deletes those past either bound, the oldest by key 1, then
  by item, first. A record past `welcome_retention` expects nothing,
  whether or not it is deleted yet.
- A **client without kind 4** finds the `log` record of such a log
  `Malformed`, as a client without kind 3 does (below), and the `hold`
  and `expected` tables unknown, so that it uses none of their records
  and deletes none on its own. A held space is no space of its: should it
  follow the space by a route of its own, it does so under a new log key
  and the records of the kind 4 log stay until it is forgotten. When a
  client that knows kind 4 opens the store again, a held space is still
  held.
- A **client without the `forgotten` table** never opens one of its
  records: the table's code is unknown to it (section 3.2, step 1), it
  uses no record it cannot open and deletes none on its own. It knows no
  forgotten list, and follows a welcome for a space on the list as it
  follows any other. When a client that knows the table opens the store
  again, it deletes the record of a space whose `log` record it finds, as
  one the other client took up again, and keeps the others.
- A `log` record of kind 3 marks a log the device follows only to check
  a welcome ([admission.md](admission.md), "Taking a welcome"): the
  welcome's space, and each log along the grant path that the space's
  snapshot carries while the check runs. The device puts it in a commit
  of its own as it follows the log, before anything else of the log, and
  puts the record again as kind 1, with the same log key, in the commit
  that keeps the space; a log the snapshot carried is forgotten instead
  when the space stays though its checks failed. A log of kind 3 when
  the device opens is forgotten (section 3.4), and a `forgotten` record of
  its space is kept: a check a restart cut short ends as one that failed,
  and the welcome comes again. A space being restored after the device's
  erasure, whose `log` record is its residue's, and one kept in memory
  only, are never of kind 3.
- A **client without kind 3** finds the `log` record of such a log
  `Malformed` (section 3.2, step 7), reports it and treats it as missing:
  it holds nothing of the log, opens none of its other records, which
  need the log key, and deletes none on its own. A space under check is
  therefore no space of its own. Should it follow the same space by a
  route of its own, it puts the `log` record again as kind 1 under a new
  log key, and the records the check left, sealed under the old one, no
  longer open (`Decrypt`) and stay until the log is forgotten. When a
  client that knows kind 3 opens the store again, a `log` record of kind 3
  is forgotten as above, and one of kind 1 is a space as any.

### 2.5 The head, events and keys

**`head`**, a CBOR map:

| Key | Value |
|---|---|
| 1 | the store's ID: 16 random bytes drawn when the store is made |
| 2 | the generation, from 1 (section 3.3) |
| 3 | the **tips**: for each log and each signer of this device that has signed there, `[log ID, author, seq, event ID]` of the newest event that signer signed there, `author` its device ID; strictly ascending by `log ID \|\| author`; at most 65,536 |
| 4 | after a restore: the generation at which it was found, 1 to key 2 |
| 5 | with key 4 only: the logs synced since that restore, strictly ascending |
| 6 | the revision the store was made under ([overview.md](overview.md), section 5.6) |

A **signer of this device** is the device itself, an administrator
pseudonym it holds ([peers.md](peers.md)), or an invite key it claimed
with ([ext-invite-links.md](ext-invite-links.md)), each an author by its
device ID ([events.md](events.md)). The next event a signer signs in a log
takes the tip's `seq` plus 1 and names the tip's event as `prev`; the
device reads them from the tips and nowhere else.

**`event`**, a CBOR map:

| Key | Value |
|---|---|
| 1 | the signed event |
| 2 | its state: 1 valid; 2 void or refused; 3 pending; 4 held `Sealed`; 5 pending on `NoHybridKey`; 6 kept alone, never judged |
| 3 | flags: `0x01`, every signature half it carries has verified; `0x02`, its verdict is provisional, or, with state 2 on a snapshot unit, that the device judged it valid before |
| 4 | with state 2 only: the class of its verdict, 1 to 64 bytes of UTF-8 |
| 5 | its first sight, a reading; absent until the device has accepted it |
| 6 | for a unit of the past of the log's kept checkpoint that the log keeps: the capabilities its author held at its place, as the adapter reads them: the meet of the capabilities of its paths at its highest level there ([roster.md](roster.md), section 3.3), 0 to 64 pairs `[name, mode]`, strictly ascending by name then mode, a name appearing with both modes when the meet keeps both; frozen when the device forgot that past, with state 1 or 2 ([units.md](units.md), "The past of a kept checkpoint") |
| 7 | with key 6, for a unit the write rule admits at its place, whether its content applied (state 1) or was refused or held waiting (state 2): its attribution there ([roster.md](roster.md), section 3.11), 1 to 64 entries `[type, ID]`, or `[type, ID, label]` for a member with a label at that place, the member reference of each member roster.md attributes it to, from the paths the write rule's step 2 finds at its place with each person's list read as it stands there, and its label, 1 to 64 bytes of UTF-8, strictly ascending by type then ID; never beside key 8 |
| 8 | with key 6 and state 2, for a unit the write rule voids: the event IDs, 1 to 64 bytes(32), strictly ascending, of the events that void it ([roster.md](roster.md), section 3.14), when there are some, which also decide whether its author re-submits it |

- The event's ID is the item, and its `log`, or for a genesis its ID, is
  the record's log.
- States 1 and 2 are a cache: a replica recomputes verdicts when its view
  changes, but for a unit of a kept checkpoint's past, whose state and key
  6 are frozen when the device forgets that past: it hands such a unit to
  its adapter with key 6's capabilities, never recomputing them from what
  it still holds, and shows its author from key 7 alone, never from the
  roster it holds now. A state 1 without flag `0x02` is read back too
  where the replica no longer holds every event of a checkpoint's past
  ([units.md](units.md), "A checkpoint's past"): the device writes the
  record again whenever the verdict it holds for the event changes, other
  than while it opens the log. Flag `0x02` marks a verdict that rests on a
  key received whole or handed over ([keys.md](keys.md),
  [units.md](units.md)), and the device's own checkpoint, which it writes
  with state 1 and flag `0x02` and writes again once it has judged it: at
  the settle after the commit, or, when the device stopped before that
  settle, at the first settle after it opens again, where it writes again
  each space event it opened valid with flag `0x02` whose verdict rests on
  no such key. With state 2, flag `0x02` on a snapshot unit says nothing of
  the verdict: it marks one the device judged valid and then void, whose
  collected units it asks for again ([units.md](units.md), section 3.7, "A
  snapshot that turns void"); a reader that does not know it ignores it.
- **Pins** ([identity.md](identity.md)) are the `event` records of a device
  list's log. The device never deletes a verified list event but those a
  list checkpoint in effect lets it forget (section 3.4), so a pin only
  grows from the kept checkpoint on.
- State 6 marks an event a log that forgot keeps without judging it: in a
  space, the envelope of a checkpoint its kept checkpoint's cuts reach, or
  of another checkpoint of the forgotten past that it keeps
  ([roster.md](roster.md), section 3.15.6, "What must be kept"), kept as
  the signed event, and a unit a partial replica witnesses that
  an event it holds rests on, until the unit is placed and its judged
  record replaces it, or nothing it holds rests on it any longer, whether
  or not its stream is released, or a full replica opens the store and
  fetches the unit whole instead ([units.md](units.md), 3.15 Partial
  replicas, "Keeping what it placed"); in a device list, the list's first event, the
  `add` and the rooting `add` each member entry of the kept record names,
  the list checkpoints the kept one's `follows` reach, and the late list
  events ([identity.md](identity.md), "List checkpoints", Forgetting). The
  genesis of a space, the roots and enrolments its kept cut names, and the
  late space events keep their judged state.
- An event that an `outbox` record names is never collected.

**`key`**, by key kind:

| Kind | Name | Value |
|---|---|---|
| 1, rotation | rotation ID (32) | a bundle ([keys.md](keys.md)) of the rotation's secrets, verified against its commitments or drawn by this device |
| 2, state received whole | `encode_set(S)`, at least two rotations | a bundle of a merged state's secrets received by wrap; provisional; deleted once derived from verified inputs |
| 3, body key | event ID (32) of a space event or a unit | `u8(1) \|\| key (32)` when this device opened or derived it; `u8(2) \|\| key (32) \|\| unit ID (32)` when a unit handed it, and `u8(2) \|\| key (32) \|\| device ID (32)` of its sender when a space snapshot this device adopted handed it ([units.md](units.md), "The space snapshot"), or of the author of the `frasil:granted` unit whose copy handed it ([units.md](units.md), 3.11 "Granted copies"), any of which makes it provisional. A record that names a snapshot's sender is written as the device adopts the snapshot, and stays as it is while the base the snapshot set stands: the device finds the snapshot again by it (section 2.8). Adopting another snapshot sets another base, and writes the record of each body key that one carries |
| 4, gap key | `u8(gap kind) \|\| encode_set(B)` | a bundle |
| 5, record key | event ID (32) of a checkpoint | `u8(1) \|\| key (32)` when this device derived the key of the checkpoint's record object from secrets it holds; `u8(2) \|\| key (32)` when a space snapshot handed it ([units.md](units.md), "The space snapshot"), which makes it provisional until the record object opens and matches its digest |

### 2.6 The mark

```text
mark = u8(1) || nonce (24)
       || XChaCha20-Poly1305(seal_key(s), nonce, store ID (16) || u64be(generation),
                             "frasil/at-rest/mark/v1" || u8(1) || device ID)   65 bytes
```

The mark holds nothing secret. It is sealed so that only this device makes
one that opens, and so that it names no store a reader could match.

### 2.7 Application keys

`app_key(K, purpose)` is a key for the application's own data: under `s`
for data of no log, such as settings, and under a log key for data of one
log, such as a space's index. `purpose` is the application's, such as
`com.example.index`. Frasil derives it and hands it over, and never stores
or uses it. When a log is forgotten, its application keys go with it.

### 2.8 Held objects

Object sealing is deterministic ([units.md](units.md), section 2.8): the
object ID is an HMAC over the plaintext under `object_id_key(S)`, the
object key an HMAC of the ID under `object_seal_key(S)`, and each chunk's
nonce an HMAC under `object_nonce_key(S)` over its associated data and
plaintext. A device that holds the plaintext, the space ID, the object ID
and `k(S)` therefore regenerates the header, every chunk and the locator
byte for byte. An application that keeps an object's plaintext as a file of
its own, because it reads files through paths, MAY therefore have Frasil
**hold** the object instead of storing its sealed chunks a second time.
Nothing changes on the wire, in object IDs or locators, or for a peer: the
other side of a transfer cannot tell a held object from a stored one.

**The policy.** A space's objects on a device are `sealed`, the default,
or `held`. The application sets the policy per space and per device, when
it opens the device or later, by giving the object provider below.

- The policy is never synced: it describes this device's disk, and another
  device of the same person may choose otherwise.
- It is not stored either: the `held` records say what is held. A store
  opened without a provider for a space that has `held` records treats
  them as not held until a provider is given, and deletes nothing.
- A space whose grant to this device carries `frasil.nothing-at-rest`
  ([ext-guests.md](ext-guests.md)) MUST NOT be held: the grant asked for
  nothing on disk. A client refuses to set `held` there.
- Frasil's own objects, the space snapshot and the stream snapshot objects
  it names ([units.md](units.md), sections 2.9 and 2.11), are read by
  Frasil and never by the application: a device stores them sealed under
  either policy. Every other object of the space follows the policy. A
  space snapshot whose stream entry a document behind its base loaded as
  a fresh history-free state is one too, as are the stream snapshot
  objects it loaded: the device stores the snapshot sealed under the
  space's state once the entry loads ([units.md](units.md), 3.8 Rebuilds,
  "A document behind its base"). It keeps neither a member's snapshot of
  which no entry loaded nor the object of an entry that did not load,
  unless it held that object before the entry came. At
  each open, a document behind its base once the adopted snapshot's
  states load takes again such an entry: from a space snapshot the log
  stores whole that no unit names, not taken at the base the `state`
  record keeps, whose sender the view grants or granted when it signed
  an event the replica holds valid, with the checks of its cover and of
  how it loads that section states.
- At open, a replica that started from a space snapshot takes the stream
  entries again from the snapshot it adopted, since only they name how
  each stream's history-free state loads ([units.md](units.md), "The
  space snapshot", "Using it", step 6). A space snapshot the log stores
  whole, whether a unit names it or not, qualifies when it was taken at
  the base the `state` record keeps, under the signature of the sender
  that the `key` records of kind 3 name for every body key it carries;
  one that carries no body key qualifies only when no unit names it, as
  the device stored it itself, and only when such a record names its
  sender or there is none. A snapshot of another sender never
  qualifies, whatever its base. Its key may rest on another space's
  keys, as a restricted space's rests on its parent's
  ([ext-restricted-spaces.md](ext-restricted-spaces.md)), so a device
  that has not found it looks again each time it derived more keys while
  it opens.
- The base and the sender do not tell apart two snapshots one sender
  signed at the same base. Of those that qualify, the device takes one no
  unit names, the smallest first. Else, of those a unit of their sender
  names, it takes the one whose stream entries name the most stream
  snapshot objects the store holds whole under a state whose key the
  device holds, then the one the sender's unit with the lowest `seq`
  names. A sender that signs a second snapshot at a newcomer's base,
  naming at least as many of those objects, and publishes it before the
  one it hands the newcomer, can therefore have it taken in its place at
  a later open, where the newcomer took its snapshot through a peer, or
  stored its own copy as the very object the sender published. That
  sender could have handed the second one at the admission; no other
  member's snapshot is taken.
- A replica that finds none, or cannot open it, loads no entry. It
  misses the snapshot when its base names by a stub a unit the log does
  not hold whole, whose content came in the snapshot alone; a base with
  no such stub misses nothing, as one a space snapshot carried along its
  grant path ([units.md](units.md), "The space snapshot") once the device
  holds that log's units with history. It looks again when an object
  arrives whole: a snapshot its sender published can reach the device
  after it opened. A replica that misses its
  snapshot reads no document that holds operations it cannot apply
  ([adapter-loro.md](adapter-loro.md)), and the device signs nothing
  that would rest on what the snapshot handed: no compaction
  ([units.md](units.md), "Compacting"), no move or carve-out of a
  document ([ext-restricted-spaces.md](ext-restricted-spaces.md)), no
  space snapshot for another
  newcomer, so that it answers a `SnapshotWant` with none, and no grant
  "from now on", which it refuses before signing anything.

**The object provider** is the application's:

| Call | Does |
|---|---|
| `stat(token) → (size, stamp)` or none | the plaintext's size and current stamp; none when it is gone |
| `open(token) → reader` | reads the plaintext at an offset |
| `create(space ID, object ID, size, hint) → writer` | a place for a plaintext being received; `hint` is what the application passed to the call that caused the fetch, empty when Frasil started it. The writer takes the plaintext in order, then `finish() → (token, stamp)`, or `abort()`, which deletes the partial file |
| `forget(token)` | Frasil no longer needs the token; the application decides about the file |

- The **token** names the plaintext to the provider, and the **stamp** says
  whether it has changed: a path, a hash, an entry ID; a modification time
  with an inode, a content hash, a version counter. Both are opaque: Frasil
  compares stamps byte for byte and never interprets either.
- Tokens are not exclusive: two spaces may hold one file through one
  token, and a `forget` from one says nothing about the other.
- For a held object Frasil keeps the `object` part 0 record, the header,
  and one `held` record (section 2.4), and no chunk records. The header is
  kept because it is small, carries the key reference of `S` that
  re-sealing needs, and is what a peer or member asks for first. The
  `held` record is sealed under the log key like every record, so the store
  still shows no object ID and no path; the disk shows the application's
  files.

**The limit.** A device that holds only an object's key, through a
reference ([adapter-blobs.md](adapter-blobs.md), section 3.7), can open its
chunks and check the digest, but cannot derive `object_nonce_key(S)` or
`object_id_key(S)`: both come from `k(S)`, and the object key tells nothing
of it. Such a device MAY hold the plaintext, and cannot serve it. The
source's members and the peer serve it instead
([ext-libraries.md](ext-libraries.md), section 3.9). A member of both
spaces serves it under the source.

### 2.9 Retention

A replica need not keep an object it can fetch again
([units.md](units.md), section 3.7). A device MAY therefore store the
objects of a space's Blobs streams ([adapter-blobs.md](adapter-blobs.md))
as a cache: it fetches an object when the application reads it, and drops
whole objects again to stay within a **budget**, a number of stored bytes
that the application sets for the device. A `retention` record (section
2.4) says, for one object the device stores as sealed chunks, which of
three states it is in:

| State | Name | Meaning |
|---|---|---|
| 1 | kept | the object stays until the application drops it; the device never drops it by itself |
| 2 | cached | the object counts against the budget, and the device drops it when the budget is full (section 3.10) |
| 3 | put | this device sealed the object, and knows of no always-on peer that holds it: the object stays as a kept one does. Once a peer holds it (section 3.10, "An object the device put") the device makes it kept when key 3 is present, and cached otherwise |

- **No record means kept.** An object that has parts and no `retention`
  record is kept. A store that a client without this table wrote holds no
  such record, so everything in it is kept: a client that knows the table
  drops nothing that it did not itself record as cached.
- **Key 2** orders the cache: the device drops first the cached object it
  read longest ago. It is the timeline's `T`, which survives a restart,
  rounded down to a multiple of 3,600, so that reading an object writes
  its record at most once an hour. The rounding is the writer's: a reader
  accepts any unsigned integer in key 2, a multiple of 3,600 or not, and
  orders by it as it stands.
- **Key 3** says that the application asked to keep an object of state 3.
  That the application asked to keep an object, and that this device put
  it and knows of no always-on peer that holds it, are two facts, and a
  record of state 3 carries both: neither request of the application's
  takes the second away, and only a peer that holds the object does
  (section 3.10). A record of state 1 says the first alone, one of state 3
  without key 3 the second alone.
- **A record of state 1 or 3 with no part** says that the device means to
  keep an object it does not hold whole yet: it fetches the object by
  itself, as it fetches Frasil's own. A record of state 2 with no part says
  nothing, and the device deletes it.
- Retention is this device's choice about its own disk, like the policy of
  section 2.8. It is never synced, nothing on the wire shows it, and
  another device of the same person may choose otherwise.
- Frasil's own objects (section 2.8, "The policy"), and the record objects
  of checkpoints ([roster.md](roster.md), "The record object"), have no
  `retention` record and are never dropped under it: the device reads them
  back from its store and cannot run without them.
- A held object (section 2.8) has no `retention` record either: its
  plaintext is the application's file, which the application keeps or
  deletes.
- The budget is not stored. It is the application's, given each time the
  device is opened.
- An application MAY instead have a device hold every object its spaces
  name, as a client without this table does. Such a device fetches each
  object by itself, records nothing for the objects it fetches, so that
  they are kept, and drops none.

## 3. Procedures

### 3.1 Sealing and opening the device keys

```text
seal_device_keys(keys, person ID, kind, unlock key), in order:
  1. The person ID is 32 bytes; kind is 1 or 2; not kind 1 with a zero
     person ID.                                                   else Malformed
  2. header = 0x01 || u8(kind) || the device ID of the keys' public
     halves || person ID.
  3. Return header || nonce || XChaCha20-Poly1305(sealing key, nonce,
     plaintext, "frasil/sealed-device-keys/v1" || header), with a random
     nonce and section 2.2's plaintext.

open_device_keys(blob, kind, unlock key, person ID, device ID or none), in order:
  1. len(blob) >= 2.                                              else Malformed
  2. blob[0] = 0x01.                                              else UnsupportedVersion
  3. blob[1] is 1 or 2; len(blob) = 235; not kind 1 with a zero
     person ID.                                                   else Malformed
  4. blob[1] = kind.                                              else WrongKeyKind
  5. blob[34..66] = person ID.                                    else WrongPerson
  6. If a device ID is given, blob[2..34] = it.                   else WrongDevice
  7. The AEAD opens.                                              else Decrypt
  8. plaintext[0] = 0x01.                                         else UnsupportedVersion
  9. The plaintext is 129 bytes.                                  else Malformed
 10. The device ID of the three seeds' public keys, the Ed25519 key
     and the kc of the ML-DSA-65 and X-Wing keys (crypto.md), is
     blob[2..34].                                                 else Malformed
```

- Steps 1 to 4 need no key, so an application reads a blob's version, kind,
  device ID and person ID before it unlocks. Step 10 derives all three
  public keys from their seeds, which the device needs right after anyway
  to sign and to compute its `kc`. A new browser that knows no
  person ID yet reads it from the passkey's user handle
  ([identity.md](identity.md)). A client MUST name the person ID it
  expects, 32 zero bytes for a device member.
- Once opened, the keys MUST be on the person's verified device list, or
  granted as a device member, before the client uses them.

### 3.2 Opening a record

```text
open(address, record, log or none), in order:
 1. The address is 33 bytes and its table byte is in section 2.4.        else Malformed
 2. The table is device-wide exactly when no log is named, and the scope
    tag is 16 zero bytes or the named log's scope tag accordingly.       else Malformed
 3. The record has at least 1 byte, and byte 0 is 1.                     else Malformed / UnsupportedVersion
 4. The record has at least 45 bytes.                                    else Malformed
 5. The AEAD opens.                                                      else Decrypt
 6. The plaintext reads as field(item) || value; the item follows its
    table's rule; its item tag equals the address's last 16 bytes.       else Malformed
 7. The value parses exactly as its table says.                          else Malformed
```

A device does not use a record it cannot open, and does not delete it on
its own. `UnsupportedVersion` is a newer device's record. `Decrypt` and
`Malformed` are damage or tampering: the client reports them and treats the
record as missing.

### 3.3 Committing

- **Deletes, then puts.** A commit applies its deletes before its puts, so
  an address it both deletes and puts holds the put record. A delete of an
  address the store does not hold changes nothing.
- **A precondition.** A store MAY accept a precondition with a commit: for
  some addresses, the record each holds, or that it holds none. It then
  refuses a commit whose precondition fails and changes nothing, checking
  and writing in one atomic step (compare-and-swap). A client SHOULD give
  the head record it read as the precondition of a commit that advances the
  head, so that two processes of one device never advance it from the same
  state. A store that accepts no precondition MUST be used by one process at
  a time: two processes that each read the head and sign from it would sign
  two events at one `seq`, a fork that nothing at the device detects.
- **One commit, one step.** An event the device signs, its `outbox` record,
  its tip in the head, and any secret drawn for it (a rotation's secrets, a
  pseudonym's seeds, an invite's secret) go in one commit.
- **Commit before sending.** A device MUST NOT send an event before the
  commit that holds it has returned.
- **Mark before commit.** Before a commit that holds an event a signer of
  this device signed, the device MUST write the mark for `generation +
  1` to the device-bound slot, durably, then commit with the head at `generation + 1`;
  once per batch when it batches writes. Other commits leave the
  generation. In restore mode `never-restored` or `none`, no mark is written.
  The order is what makes `continuity` sound: the slot is never behind a
  head that holds a signed event. Written after the commit, a crash between
  the two would leave the slot at the generation an older backup's head
  also holds, and a restore of that backup would then look current
  although the device signed and sent events since. Written before, the
  same crash leaves the slot ahead of the head, which costs one sync
  (section 3.5).
- An `outbox` record is deleted when its event becomes durable. A lost one
  is repaired by the next exchange of heads.
- The device keeps its reading in `timeline` at least once a minute while
  it runs, and at shutdown.
- A device that starts sending ephemeral messages reads `e`, commits
  `e + 1`, then uses `e + 1`.

### 3.4 Forgetting a log, and re-keying

- **Forgetting.** When the device leaves or is removed from a space, or the
  person removes it from this device, the device deletes the log's `log`
  record in one commit, then the log's other records by their scope prefix.
  From then on no record of the log that the medium still holds can be
  opened, even with the unlock key. A device that forgets a space by its
  own choice while the roster still grants it first puts a `forgotten`
  record of it ([admission.md](admission.md), "The forgotten list"). A store that can SHOULD then leave no
  copy of the deleted records in its file: overwrite them in place rather
  than free their pages, and empty any journal or write-ahead log that
  still holds them. A store that cannot, such as a browser's, leaves them
  to its own compaction (section 4, "Remanence").
- **Re-keying.** After a valid erasure ([peers.md](peers.md)) a device MAY
  re-key the log: draw a new `L`, seal every remaining record again under
  it, replace the `log` record, and delete the old records. What the
  erasure removed then stays unreadable on the medium, at the cost of one
  pass over the log.
- **A device's own erasure.** A device that drops a space for its own
  erasure ([peers.md](peers.md), section 3.16) keeps, in one commit with
  the drop, the log's `log` record, its `pseudonym` records, its tips, the
  `event` record of that erasure, its `peers` record, and a `state` record
  with key 9 alone, the administering devices of its view, and deletes the
  log's other records.
  The erasure's first sight (key 5) is when the bound of peers.md starts,
  and a restart reads it there; for an erasure signed again, the newest
  one's. It forgets the log (above) once each peer has answered `erased`,
  or once the application gives the space up.

- **Forgetting before a checkpoint.** A device that forgets a log's events
  before its kept checkpoint ([roster.md](roster.md), section 3.15.6; for
  a device list, [identity.md](identity.md), "List checkpoints"), in one
  commit: sets `state` key 7 to the kept checkpoint's ID; deletes the
  `event` record of every event it forgets; puts a `dropped` record of
  origin 1 for each, with its kind, and, in a space, with its height
  (key 3) exactly when it is a parent of an event the log keeps of the
  kept checkpoint's past, and with what it gives an event that names it
  as a parent (key 4), as the device reads it in its log before the
  commit, for every event it drops, whether or not an event the log keeps
  names it ([events.md](events.md), 3.11 Cuts, "A parent the replica
  dropped"); a record whose reading waits, as for a body the device could
  not open, has no key 4; marks state 6 on each event it keeps alone; and
  deletes the `event` record in state 6 of each envelope it does not keep,
  so that its store holds in state 6 exactly the envelopes it keeps. A
  device tells, as it opens a space's log, that it forgot the log's past
  by key 7 beside a `dropped` record of origin 1; it then keeps every
  envelope its store holds in state 6, by no other rule. A checkpoint it forgets and
  keeps the envelope of has both: its `event`
  record, in state 6, and its `dropped` record, with key 3 as for any
  event it forgets.
  A stub the log holds of the kept checkpoint's past that a kept event
  cites, other than one of a stream's base (keys 1 and 2), is dropped the
  same way, with the stub's kind and height, and the cuts the stub
  carries as key 4: the snapshot unit that
  carried it is void, or places only after the kept checkpoint, so it
  would not give the stub back before what cites it places. The stubs of
  dropped space events are these `dropped` records, never `state` keys 1
  and 2, which hold only a stream's base of units ([units.md](units.md)): a
  space event has no stub there. A later forgetting under a newer kept
  checkpoint adds to the `dropped` records and replaces key 7, and gives
  key 3 to each record whose event a kept event still cites; key 4 of a
  record it leaves as it is, and a record without key 4 gains none, since
  the device no longer holds the event to read it. It also writes
  keys 6 to 8, and freezes state 1 or 2, on each unit of that past it keeps,
  in the same commit. It keeps the `key` records of kind 1 of every
  rotation whose state seals a unit, object or name it keeps, though it
  drops the rotation event: those secrets were checked against the
  rotation's commitments when it held the event, so a kept unit sealed
  under that state opens after a restart without it. After a
  restart the device places each kept event on its dropped parents at the
  heights key 3 gives, a record without key 3 adding nothing
  ([events.md](events.md), "Placement and order"), so that it keeps the
  height it was judged at, and reads what each gives from key 4, a
  record without key 4 giving what a parent dropped without that record
  gives ([events.md](events.md), 3.11 Cuts). Height and key 4 alone are
  kept: a dropped `prev` is not checked against its chain again, and
  nothing else reads a dropped event. A device that reads the envelope of
  a checkpoint it keeps, in a log whose past it forgot, and no `dropped`
  record of it, places what cites it as on a dropped parent without key 3.
  A unit of that past that the device collected and that reaches
  it again ([roster.md](roster.md), section 3.15.6, "What a replica
  forgot") gets a `dropped` record of origin 1 with kind 4 when it
  arrives, before the events it arrived with are stored, with key 4 read
  from its envelope and what the log holds of its parents, unless that
  reading waits, and unless it has one, which keeps its keys 3 and 4; it
  gets no `event` record. A unit of that
  past that the device holds late and drops, as it opens or after it takes
  in events, has its `event` record deleted in the commit that writes its
  `dropped` record, with key 3 when an event the log holds or waits on
  cites it, and key 4 as the device read it before it dropped the unit.
  A device that reads such a record without this rule places what cites
  the unit as on any dropped parent.
- **Starting from a checkpoint.** A newcomer, a restored member or a
  device that lost its store, admitted from a checkpoint, commits before it
  judges anything after it: `state` key 7, the kept checkpoint's ID; a
  `key` record of kind 5 with the record object key the snapshot handed
  it; the record object's parts in `object` records; and, as peers answer
  `Missing` for parents it fetches, a `dropped` record of origin 2 for
  each, so that after a restart it places the events that cite them as
  before and never fetches them again. It puts an `event` record in
  state 6 for each envelope the snapshot hands it. A device that opens a
  space's log with key 7 and no `dropped` record of origin 1, whose past
  it has not forgotten, keeps, of the envelopes in state 6, those the rule
  for starting from a checkpoint keeps
  ([roster.md](roster.md), section 3.15.6, "Starting from a checkpoint"),
  and holds the others aside; their records remain. One that starts again
  from another checkpoint deletes, in the commit that adopts it, the
  `event` record in state 6 of each envelope it lets go. Its list holdings follow
  the lists' own rule below.
- **Lists after a list checkpoint.** A device that holds a person's list
  from a list checkpoint on keeps in that list's log: `state` key 7, the
  kept list checkpoint; the kept checkpoint and every list event after it,
  judged; the events kept alone, in state 6; and a `dropped` record for
  every list event it forgot, which a sealed copy names
  ([units.md](units.md), the `frasil:system` state's key 5). It keeps
  nothing else of the list.

### 3.5 Continuity

The application names its **restore mode**:

| Mode | Meaning |
|---|---|
| `device-bound` | the application gives a device-bound slot: a place no backup restores, such as a keychain item bound to the device and left out of backups. An application SHOULD use this mode wherever the platform has such a place. |
| `never-restored` | the application states that its store is never restored from a backup. It MAY state it for a browser's storage. |
| `none` | neither: every start counts as a restore |

The mark is opened in order: at least 1 byte (`Malformed`); byte 0 is 1
(`UnsupportedVersion`); exactly 65 bytes (`Malformed`); the AEAD opens
(`Decrypt`).

Before `continuity`, a head that opens without key 6, or with a revision
other than the device's, refuses the whole store as `RevisionMismatch`:
the store was made under another revision, so its events and keys
may not open under this one. The device reads no other record of it,
writes nothing to it, and signs nothing; the application starts the
device again on an empty store, and everything it shared comes back by
sync. At every open of the store:

```text
continuity(mode, head, mark), in order:
 1. The store has no head.                                               Restored
 2. mode = never-restored.                                               Current
 3. mode = none; or no mark in the device-bound slot, or it does not open. Restored
 4. The mark's store ID and generation equal the head's.                 Current
 5. Otherwise.                                                           Restored
```

- A store, its head and its mark are made when the device's keys are, and
  before it first signs; keys that open with no head mean a lost store.
- A store restored from a backup has a head older than the mark exactly
  when the device signed after the backup. A backup after which it signed
  nothing passes as current, and lacks nothing it signed.
- A crash between the mark and the commit counts as a restore and costs one
  sync. Step 5 also covers another store's mark under the same keys.

### 3.6 After a restore

When `continuity` gives `Restored`, the device:

1. **Records it:** with `g` one above the larger of the head's and the
   mark's generation (the head's alone if no mark opens), it writes the
   mark for `g` and commits the head at `g`, key 4 set to `g`, key 5 empty,
   and its tips kept.
2. **Syncs a log before it signs there.** Before any signer of this
   device signs in a log not in key 5, the device fetches from a peer or a
   member that holds the log the newest event of each of its signers
   there, places it, sets each tip to the newer of the two, and adds the
   log to key 5 ([events.md](events.md), restored devices). A log it has
   never heard of is no exception. A log the device originates after the
   restore is the one exception: when the device creates a space, writing
   its own genesis and holding the only replica, it adds that log to key 5
   in the same commit as the genesis, so it may sign there at once with
   nothing to fetch. This holds only for a genesis the device generates
   itself; a genesis learned from another party stays subject to this step.
3. **Waits, or returns as a new device,** if no reachable party holds a log.
4. **Restarts its ephemeral epoch** above any it used
   ([ext-ephemeral.md](ext-ephemeral.md)).
5. **Counts the time since the backup as time off,** by keeping the
   restored reading.

Everything a log holds comes back by sync, including wraps and body keys
for this device, and the secrets of a rotation it signed after the backup
by a delivery ([keys.md](keys.md)). A restore loses for good only what the
device held alone: its own events no party received; a pseudonym's seeds
drawn after the backup, whose administrator slot an administrator then disowns and grants
again ([peers.md](peers.md)); and a claimed link's secret, whose successor
step 2 finds as its own. A backup restore changes no verdict and is not a
member restored by a merge.

### 3.7 A memory-only log

A client MAY keep a log in memory only, as
[ext-guests.md](ext-guests.md) requires for a grant that carries
`frasil.nothing-at-rest`. Its log key and records are never committed to
the store, and the head holds no tip and no `log` record of it. After a
restart the device holds nothing of the log, so it treats the log as
restored (section 3.6, step 2) before it signs there. What section 2.9
says of the objects of such a log is kept in memory with them, and the
budget counts the object bytes the device holds in memory for it.

### 3.8 What is never written

A passkey's PRF output and the passkey member's keys; a recovery key's
secret; a link's secret before the person consents to claim it; the
admission exchange's ephemeral seeds and transcript; member endpoint keys,
except the next one's seed ([ext-next-endpoints.md](ext-next-endpoints.md));
ephemeral messages, ephemeral slot values and receiver nonces; a deposit
grant, and a batch's nonces, blinds and inputs before it is finished
([ext-deposit-tokens.md](ext-deposit-tokens.md)); derived keys, which are
recomputed from the `key` table; a continuity key's secret key, which is
recomputed from the identity seed ([crypto.md](crypto.md), "Key sets");
verdicts, except as the `event` table's cache; and other holders' public
keys as such: no table holds them, and a device finds them again by their
hash in the records it holds
([crypto.md](crypto.md), "Keys by their hash"), so keys it learned only
from an admission exchange are gone after a restart, as the exchange is.

### 3.9 Held objects

In this section `c`, `n`, `plain_i`, `aad_i`, `nonce_i`, `chunk_i`, the
header, the digest and the locator are [units.md](units.md), section 2.8's,
for the object's own state `S`, and the device holds `k(S)` unless a step
says otherwise.

**Putting.** `put_held(space, token)`, in order:

```text
1. stat(token) gives a size and a stamp.                              else Changed
2. Pass one reads the plaintext through open(token), from offset 0
   to the size, and computes the object ID over it. The read gives
   exactly the size.                                                  else Changed
3. Pass two reads each plain_i again, seals chunk_i, and hashes the
   header and each chunk into the digest; it ends with the locator.
   Each sealed chunk is uploaded to a connected peer or member, or
   discarded. A read that gives other than plain_i's length           else Changed
4. stat(token) gives the size and the stamp of step 1.                else Changed
5. One commit: the object part 0 record with the header, and the
   held record with the token and step 1's size and stamp.
```

- Pass one comes first because the ID is in every chunk's associated data:
  no chunk can be sealed before the whole plaintext has been read. Two
  passes over the file with nothing in memory beat one pass with the whole
  file in memory.
- On `Changed` nothing is committed. A later upload reads the file again.
- Dedupe is unchanged: equal plaintexts under one state give one ID,
  whether the object is put from memory or held.
- An application that holds a file MAY put it this way under `sealed` too;
  the device then stores the chunks of pass two and no `held` record.

**Serving.** Before a device announces a held object in `ObjectHave` or
serves any chunk of it ([units.md](units.md), section 3.14), in order:

```text
1. stat(token) gives the size and the stamp of the held record.       else not held
2. For each chunk i to serve, the device reads plain_i at offset
   i·c through open(token), computes nonce_i and seals chunk_i.
   The read gives exactly plain_i's length.                           else not held
3. A serve that reads through from chunk 0 to chunk n − 1 computes
   the object ID and the digest in the same pass. The ID is the
   record's item, and the digest is that of the locator the request
   named, in ObjectWant or ObjectHave.                                 else not held
```

- A chunk depends on nothing but `aad_i` and `plain_i`, so chunks serve in
  any order, and a resumed upload gets the same bytes.
- **Not held:** the device withdraws the object from `ObjectHave`, deletes
  the `held` record, keeps the header, does not call `forget`, and
  reports the token and the object ID to the application, which MAY put
  the changed file as a new object. The object stays fetchable from peers
  and members that hold it. When none does, as when a file put while no
  peer was reachable is saved over before one is, the object is lost: the
  units that name it still go to peers without it ([units.md](units.md),
  section 3.4, item 7), and readers find it missing. A put that waits
  until a peer holds the object, before the unit is written, never loses
  it this way. The receivers' checks of [units.md](units.md), section 3.3,
  each chunk's AEAD, the digest and the ID, remain the safety net for
  whatever a stamp misses.
- A device that holds no provider for the space, or a record of a
  reference ("The limit"), announces and serves nothing of the object.

**Receiving.** A device under `held` that fetches an object it does not
hold, in order:

```text
1. Once it holds the header, create(space ID, object ID, size, hint)
   gives a writer. For a reference, the space is this space.
2. It fetches the chunks in order from 0, opens each under the
   object key (units.md, section 3.3, step 6), writes the plaintext
   through the writer, and hashes the header and each chunk, as
   sealed, into the digest. A chunk that arrives before one it
   follows waits in memory.                                           else Decrypt
3. Once every chunk is written: the digest is the locator's (step
   0), and with k(S) the object ID computed over the written
   plaintext is the header's (step 7). With the object key alone
   the digest is the only check of the whole.                         else ObjectMismatch
4. finish() gives a token and a stamp. One commit stores the object
   part 0 record with the header, and the held record.
```

- A device MAY bound how many chunks wait in memory in step 2. A chunk
  that arrives further ahead of the next one to write than its bound is
  not kept, and the device asks for it again.
- On any failure the writer is aborted, which deletes the partial file,
  and nothing is committed; the device asks another party for the object,
  as for any chunk that fails.
- A reference's `held` record is like any other, and the device never
  announces it ("The limit").

**Forgetting and collecting.** Before it deletes the `log` record (section
3.4), the device scans the log's `held` records and calls `forget(token)`
for each. When it collects an object that no unit references
([units.md](units.md), section 3.7), it deletes the `held` record and
calls `forget(token)`. The application decides about the file: a store by
content hash may still serve other spaces, and a mirrored folder may be
something the person wants to keep. Frasil deletes nothing of the
application's.

**Changing the policy** is a local pass, one object per commit:

- To `held`: for each object of the space the device holds whole, it reads
  the plaintext ([units.md](units.md), section 3.3, with `k(S)` or, for a
  reference, with the object key), writes it through `create` and
  `finish`, and in one commit puts the `held` record and deletes the chunk
  records and the object's `retention` record, if it has one.
- To `sealed`: for each `held` record, it seals the chunks again as
  "Serving" does, from chunk 0 to chunk `n − 1`, and in one commit puts
  the chunk records and deletes the `held` record, then calls
  `forget(token)`. It puts no `retention` record, so the object is kept. An object found not held is withdrawn as "Serving"
  says, and stays fetchable.

**Rotation.** A held object stays under its original state, as a stored
one does ([units.md](units.md), section 2.8): the device keeps that state's
secrets in its `key` table, so it can seal the chunks again for as long as
it is a member. Re-keying after an erasure (section 3.4) seals
`held` records again like any record.

### 3.10 Retention

**Recording.** A device that fetches an object into its cache commits the
object's `retention` record of state 2 before, or in the commit of, the
first part it stores of it, so that a crash between the two leaves no part
that counts as kept. It commits none before a part arrives: a read that
fetches nothing writes nothing. A device that seals an object itself commits a record
of state 3 for it, and MAY commit the record after the parts: until it
does, the object is kept. The record has key 3 when the object was kept
before the device sealed it, by a record of state 1 or by parts with no
record, so that an object that is kept stays kept when the device puts the
same bytes again; it has none when the device held nothing of the object,
or held it with a record of state 2. A record of state 3 that stands when
the device seals the object again stays as it is. When the application
asks to keep an object, the device commits a record of state 1 in place of
one of state 2 or of none, and puts key 3 in a record of state 3: it never
replaces a record of state 3 by one of state 1. A read of a cached object
puts its record again when key 2 changes.

A part another party sends is stored only while the device means to hold
its object, as found in the step that stores it: the object has a
`retention` record, or parts with none, or the device or the application
asks for it at that moment. A part that arrives after the device dropped
the object, or after the read that asked for it gave up with nothing
stored, is discarded: stored, it would have no record and count as kept,
and the device would fetch the rest by itself. While parts of an object
are being written, the device drops nothing of the object, so that no
write leaves parts whose record or earlier parts went meanwhile.

A part asked for before the device held a unit that names its object is
recorded under state 2, as a blob's is. Once a unit the device holds
shows the object to be one it holds by itself, Frasil's own or an object
that a unit names and no entry of a Blobs stream does, the device deletes
that record and drops nothing of the object: it has none, as section 2.9
says.

**An object the device put.** A record of state 3 stands while this device
may hold the only copy of the object. Whether a unit that names the object
is durable does not say otherwise: an acknowledgement is about events
alone ([units.md](units.md), section 3.13), a peer stores a unit ahead of
its object ([peers.md](peers.md), "A unit ahead of its object"), and in a
space whose peer the device has not heard since it opened a member's
acknowledgement makes the unit durable. Nor does a peer's answer that it
holds the object, taken alone: a peer collects an object that no stored
unit has referenced `orphan_grace` after it received it
([peers.md](peers.md), "Objects"), so a peer that answered, and
acknowledged the unit afterwards, may hold the unit and none of the bytes.

A unit **names** the object here as it references it at a peer
([peers.md](peers.md), "Objects"): the device's log holds the unit, the
unit lists the object's locator in `objects`, and it is neither replaced
nor released. For this rule a device counts as replaced each unit in the
cover of a snapshot unit its log holds, whether or not the replica uses
that snapshot yet, and as released each unit of a released stream. A unit
that lists another locator with the same object ID does not name the
object.

The device replaces the record only once both hold of one always-on peer
of the space, the same in both, in this order:

1. the heads that peer last acknowledged to this device have a unit that
   names the object in their past; and
2. the peer answers that it holds the object whole, to a question the
   device put to it after it took that acknowledgement: the device's
   upload of the object ([units.md](units.md), section 3.4, item 7), or a
   fetch of one of its chunks ([units.md](units.md), section 3.14), which
   a peer serves only of an object whose upload completed
   ([peers.md](peers.md), "A unit ahead of its object").

When it answers, the peer stores a unit that references the object and
holds its bytes: the object is referenced there, and is not collected as
an orphan. The record that replaces the one of state 3 is of state 1 when
key 3 is present, and of state 2 otherwise; the device then drops cached
objects as before a write (below, "When"). No time bounds the rule, and no
answer to a question put before the acknowledgement releases the object,
whatever its age: the peer may have collected the object between its
answer and the unit. The acknowledgement counts whatever its age, as the
device keeps it (section 2.4, `ack`), since the question follows it. An
answer of one peer and an acknowledgement of another release nothing: the
first peer may hold the object with no unit that names it, and collect it.
Where an answer does not say which question it answers, as `ObjectHave`
does not on a stream ([units.md](units.md), section 3.14), it counts only
if every chunk of the object that the device sent on that connection was
sent after the acknowledgement; a device that sent one before asks by a
fetch.

Until then the object is never dropped for the budget, whether the space
has an always-on peer, is paused, or gains or loses its peer meanwhile,
and whatever the application asks but to drop it in a space with no
always-on peer. A device reads which units name the object from its log.
In a space with no always-on peer the record stays of state 3, and the
object stays until the application drops it.

So a device asks an always-on peer whether it holds each object of state 3
that no unit waiting for that peer's acknowledgement names:

- when it is granted the right to store in the space on a connection;
- once that peer has acknowledged a unit that names the object, if the
  device has not asked it since that acknowledgement; and
- at upkeep, no more often than once in 1,800 seconds of its timeline.
  This rule waits, and counts by the lower estimate
  ([overview.md](overview.md), section 6.4).

The question is the upload a writer makes before a unit, or the fetch of
item 2, and no other message: a peer that holds the object answers so, and
one that does not takes the upload. A fetch that brings no chunk is no
answer: the next time the device asks that peer, it uploads the object,
and asks by a fetch again once the peer holds the upload whole. A record of state 3 may thus stand
where the peer holds the object: after a crash between the answer and the
commit, when the unit reached the peer through another device, or when the
device put again bytes the peer had answered for. A peer that refuses the
upload is not asked again on that connection.

**A put object that no unit names.** A record of state 3 waits for a peer
to hold a unit that names the object. When no unit in the device's log
lists a locator of the object any more, as when the entry was removed and
a snapshot the replica uses replaced the units that listed it, no peer
will hold such a unit: the device replaces the record as above, by one of
state 1 when key 3 is present and of state 2 otherwise, and asks no peer
for the object again. No entry this device can read names the object
then, so no read of it is lost. The record stays while a unit that lists
the object is only counted as replaced or released by the rule above, in
the cover of a snapshot the replica does not use yet or in a released
stream, which a restore brings back ([peers.md](peers.md), "Release and
restore"). A partial replica ([units.md](units.md), section 3.15), whose
log does not hold every unit, replaces no record this way.

**What is never dropped.** To stay within its budget a device drops only
an object whose `retention` record has state 2, and never:

- an object with no record, or with a record of state 1 or 3, with or
  without key 3;
- one of Frasil's own objects, or a checkpoint's record object (section
  2.9), whatever record it has. Of the objects a snapshot unit of a Blobs
  stream lists, its stream snapshot object is Frasil's own; the objects of
  the current entries, which it lists beside
  ([adapter-blobs.md](adapter-blobs.md), "Compaction"), are blobs;
- an object that a unit names which a signer of this device signed and
  which is not yet durable ([units.md](units.md), section 3.13): the
  device may hold its only copy. A durable unit says nothing of its
  objects, which is why an object the device put has a record of state 3;
- an object that a read or a transfer on the device is using. A read
  that gives the object whole uses it until it returns; a reader, which
  gives the object's bytes as the application asks for them, uses it
  until the application ends or drops the reader, whether or not it has
  given the last byte; and a transfer uses the object while it writes the
  parts it brought, until the device holds them.

**Dropping** an object, for the budget or because the application asks,
is one commit that deletes the object's `retention` record and every
`object` record of it, the header with the chunks: never some of its parts
and not others. With them the device forgets everything it found out about
the stored bytes while it ran, such as that they hash to the object's
locator ([units.md](units.md), section 3.3, step 0): it never wrote any of
that (section 3.8), and what it later holds of the object is checked
again from the start. The application may drop a kept object. It may not
drop one of Frasil's own objects or one in use, nor, in a space with an
always-on peer, an object of a unit that is not yet durable or an object
whose record has state 3, with or without key 3, which the peer is about
to take: that the application asked to keep the object does not make it
the application's to drop. In a space with no always-on peer the
application decides: no party there is bound to take the object.

**After a drop** the device holds nothing of the object and treats it as
absent by its own choice: it does not fetch the object again by itself,
and fetches it when the application next reads it, from a peer or member
that holds it, with every check of [units.md](units.md), section 3.3. An
object that no other party holds any more, as an older version of a file
may be ([units.md](units.md), section 3.7), cannot be fetched again: an
application keeps the objects it must not lose.

**When.** A device drops cached objects, least recently read first by key
2, before a write that would take its cached bytes past the budget, and
when it finds them past the budget at upkeep.

A store may have less room than the budget names, and refuse a commit of
`object` records for want of it while the cached bytes are within the
budget. A device MAY then drop cached objects in the same order, never an
object the refused records are parts of, until as many stored bytes went
as those records take, and make the commit once more. It makes it no third
time: parts still refused are not stored, and nothing is recorded for an
object that then has no part.

Two kinds of object are held **beside the cache** while the reads that
fetched them run: an object fetched for a read that is to store nothing
once it ends, and an object larger than the whole budget, which is every
object under a budget of zero. Such an object has a record of state 2, so
that after a crash it is the cache's to drop. While a read uses it, its
bytes count against no budget and the device drops no other object to make
room for it; once no read uses it, the device drops it, whichever read
fetched it. A read that leaves its object in the cache and uses such an
object takes it into the cache, unless it is larger than the whole budget,
and the device then drops other cached objects as before a write, so that
the cache stays within the budget. What a device stores beyond its
budget is therefore only what running reads hold. A device that finds, in
its cache, an object larger than the whole budget drops it before any
object that fits.

**A client without this table** never opens a `retention` record: the
table's code is unknown to it (section 3.2, step 1), it uses no record it
cannot open and deletes none on its own. It fetches and keeps objects as
before and leaves the records where they are; they go with the log
(section 3.4). When a client that knows the table opens the store again,
what the other client fetched has no record and is kept, an object whose
record still stands is as its record says, and a record of state 2 whose
object has no part left is deleted.

The rule holds for an object the other client held only part of, as a
client that fetched objects when the application asked may have left one:
its parts have no record, so the object is kept, and a device fetches by
itself the rest of an object it keeps (section 2.9). On its first open
such a store therefore grows to hold each of these objects whole, outside
the budget, until the application drops them. A client MUST NOT guess that
a part with no record was meant for a cache: nothing at rest says so, and
dropping it could drop a copy the application relies on.

### 3.11 Error classes

Besides [overview.md](overview.md)'s `Malformed`, `UnsupportedVersion` and
`Decrypt`, and [units.md](units.md)'s `ObjectMismatch`:

| Class | Meaning | Sort |
|---|---|---|
| `WrongKeyKind` | sealed device keys of another kind than the caller asked for | final |
| `WrongPerson` | sealed device keys of another person than the caller expects | final |
| `WrongDevice` | sealed device keys that name another device than the caller expects | final |
| `Changed` | a held put whose plaintext is gone, or changed while it was read | decision |

`continuity` returns `Current` or `Restored`, and a serve of a held object
finds it held or not held; neither fails.

## 4. Security considerations

- **A reader of the store** without the unlock key learns the sealed device
  keys' header, how many logs and how many records of each table each log
  holds, record lengths, and when records change: that a device holds three
  invites, say, or how many events are not yet durable. It learns no log,
  event or object ID, peer, name or key. The `retention` records add how
  many objects of a log the device recorded as kept or cached, without
  which is which, and, to one who watches the store change, that some
  object of the log was read in an hour, not which.
- **Sealed under the device, not the space,** so old space keys open
  nothing in a stored copy.
- **Rollback.** The mark catches a rolled-back head. An attacker who rolls
  back both the store and the device-bound slot makes a restore look current, and the device may
  fork its chain where it signed since; only its own later events there are
  void. A deleted `event` record of the newest event cannot cause a fork,
  because the next `seq` comes from the tips. Only the head is covered by
  the mark: any other record that was once valid at its address opens when
  it is put back there, while the head stays current, and nothing at the
  device detects it. Such a record never makes another party accept
  anything it would not, and never forks the device's chain. What each of
  the device-wide counters and a log's own records does when it is put
  back alone:

  | Record put back | What follows | What detects it |
  |---|---|---|
  | `epoch` | The device starts its next run at an epoch it already used (section 3.3). Receivers that remember a higher counter in that epoch, or the forgetting of a higher epoch, refuse as `Replayed` its ephemeral slot values, and its ephemeral messages but those within the 64-counter window that they never accepted, until its counter passes theirs, as after the second restore of one backup ([ext-ephemeral.md](ext-ephemeral.md), section 3.2). Nonces stay random, so nothing is sealed twice under one nonce. | `Replayed` at receivers; nothing at the device |
  | `timeline` | The device starts from the older reading. With a wall clock known at that reading and now, the time since counts as time off and the timeline is about where it was. Without one, the timeline goes back by the time between the two readings: a rule that waits on the lower estimate waits longer by that much. The run number repeats one already used, so the upper estimate between a reading of that earlier run and now, with no wall clock on either side, is taken as within one run ([overview.md](overview.md), section 6.4) and can come out short: a rule that stops after a time stops later, by at most the time rolled back. | Nothing |
  | `state` | The log's older base: events that rest on the newer base lack their parents until sync or a snapshot brings them again. An older last completed sync: under [ext-guests.md](ext-guests.md)'s online-only policy the device stops writing sooner, until it syncs. A leave request no longer recorded: the member that sent it writes again under its own write rule, until an administrator removes it. The personal space no longer marked: the device finds it again from the space's recovery entries, or is told again. A claim marked again with its `claim` record present changes nothing; with it gone, the device forgets the log as a claim that never finished. A route from peers no longer recorded: the device presents the space to no peer until it has read its mark, which then reaches it only from a member. | Nothing |
  | `leave` | A request's items again after it was acted on, or an earlier request's after the device asked again: the device hands them over again, and an administering device answers them, or refuses one whose grants are no longer the member's (`Stale`), until the items end again by an acknowledgement, the roster or their 30 days. A record deleted alone: the device says that its leave was acted on only from the records it keeps, and while the member a deleted record named holds in force a grant the requests named, it does not say so. | Nothing |
  | `declined` | A decline's items again after an acknowledgement ended them or the decline settled: the device hands them over again, collects its device mailbox again at the peers key 6 names, and keeps no deposit of them, an administering device answers them or refuses them as any request, and the decline is pending again until an acknowledgement or its 30 days settle it once more, which may tell the application again. A record deleted alone: the device hands the items over no more and lists no decline of the space, while the deposits kept go on until a peer takes them or their 30 days pass. A pending record put back over the settled one, beside a log of kind 4 of its space held since, leaves that log held, its `hold` record's key 1 being after key 4, but for a space held again in the second the decline was made and reaching the device by no grant in force key 2 does not name: the device forgets that one as it opens, with the application's answer still to come. A `timeline` record put back changes neither: a `hold` record keeps the `T` it was put with, and one put while the record was pending has a key 1 after its key 4 whatever the timeline read. | Nothing |
  | `notice` | A record put back after it was deleted, its notice's `expires_at` not passed: the notice is `Replayed` as before. Deleted alone before it is spent, as by putting back an older store: the device takes the notice again when it next reads it, as it opens, and forgets a space held only under grants of the person it names, which a hold made since the record was taken, as after the application took the space off the forgotten list, would otherwise have kept. A `timeline` record put back leaves `hold` records as they were put. | Nothing |
  | `ack` | The device remembers less of what that peer or member acknowledged: a party that then serves less than it last acknowledged, but no less than the record put back says, is not reported `RolledBack` ([units.md](units.md), section 3.13). Which events are durable comes from the `outbox` records, not from `ack`. | Nothing |
  | `key_set_written` | An older `seq`, or none: the device writes its statement in the space again with its next unit there, the same statement in a second unit, which every pin finds unchanged ([crypto.md](crypto.md), "Key-set pins"). | Nothing |
  | `retention` | The object's older state. A record of state 2 put back over one of state 1 lets the device drop an object the application asked to keep; the object was cached before, so another party served it or took it. A record of state 3 put back over one of state 1 or 2 keeps an object that a peer holds until that peer answers for it again, and then makes it kept or cached as its key 3 says. A record of state 3 without key 3 put back over one with it forgets that the application asked to keep the object, which is cached once a peer holds it. No record of state 2 is older than one of state 3 for the same put, so none is put back over it. A record put back for an object dropped since has no part: state 1 or 3 fetches the object again, state 2 is deleted. A record deleted alone leaves its object kept. | Nothing |

  Other rolled-back or deleted records lose data in the same way, never
  forge it.
- **Remanence.** Until a log is forgotten or re-keyed, someone who later
  obtains the unlock key and the medium's old blocks could read its deleted
  records. Forgetting deletes the `log` record, whose sealed log key opens
  the rest, so a store that keeps no copy of deleted records in its file
  (section 3.4) leaves nothing that opens. Below the file system nothing
  is in reach: flash storage remaps and keeps old blocks, and file system
  snapshots and backups keep old files. A browser's store compacts on its
  own schedule, so a forgotten log's records may stay in its files until
  then. A memory-only log (section 3.7) writes nothing to begin with.
- **The unlock key is the protection.** A kind 2 key kept in a file beside
  the store, or backed up with it, protects nothing.
- **A passkey's unlock key** opens the sealed device keys of every browser
  of that person sealed under it, and through each store secret that
  browser's whole store. It does not give the passkey member's keys.
- **An older sealing** of the same keys can be put back by whoever can
  replace the stored bytes, undoing a re-sealing under a new passkey. The
  format has no counter: a replaced passkey is revoked on the device list,
  and a browser whose passkey may be stolen is revoked too.
- **Swapped sealed keys.** The header is associated data and the client
  names the person it expects, so another person's or device's blob is
  refused before a key is tried, and a changed header fails to open.
- **Nonces** are random per seal, 24 bytes, so repeats stay negligible
  without state.
- **Not defended:** code running in the application while the device is
  unlocked; memory the operating system swaps or dumps; the application's
  own copies; a restore of both the store and the device-bound slot.
- **A held object is not defended at rest.** Its plaintext is readable from
  a stolen or imaged disk, with no unlock key. The store still shows no ID
  or path; the files show their own names. "The application's own copies"
  above already covers these files: `held` only stops the sealed second
  copy. The platform's disk encryption protects them, and a client's
  documentation SHOULD say so.
- **A removed member keeps its held copies readable.** Forgetting a log
  makes Frasil's records unopenable; the files stay until the application
  removes them, and Frasil only asks, with `forget`.
- **Remanence of a held object** is the application's: deleted plaintext
  leaves old blocks on the medium, where a re-keyed store leaves nothing
  readable.
- **Held is chosen explicitly** by the application, per space, on this
  device, and never by a peer, a member or a grant. A grant that carries
  `frasil.nothing-at-rest` is never held.
- **Nothing changes for peers or the network:** a held object's bytes,
  ID and locator are the stored object's, and no message says which form
  a device keeps.

## 5. Test vectors

[at-rest.json](vectors/at-rest.json), with fixed seeds, nonces and IDs:

- `device`: a browser's four secrets, its public keys, `kc` and device ID.
  `derivations`: seal and tag keys of the store secret and of a log key,
  two scope tags, and two application keys.
- `sealed_device_keys`: kind 1 under a passkey's unlock key, kind 2, and a
  device member with a zero person ID, each with every intermediate value.
  `sealed_device_keys_refusals`: nineteen blobs refused by section 3.1,
  among them another person's unlock key from the same passkey, a blob
  sealed directly under a kind 2 key, and a changed person ID that only the
  AEAD catches.
- `records`: one record of every table but `held`, from item and value to
  the sealed record, with the log key of a log other than the space's;
  all five key kinds; an `event` record of a unit of a
  forgotten past with its frozen capabilities, one name in both modes,
  and its attribution with labels (keys 6 and 7), one whose content its
  adapter refused, still attributed, and one the write rule voids, with
  the events that void it (key 8); a `log` record of a space followed
  only to check a welcome (kind 3), and one of a space held for the
  application (kind 4); `hold` records of a held space, of one that was
  on the forgotten list, and of a log a held space's snapshot carried;
  an `expected` record; a `state` record with the
  incarnations expressed again (key 8), and one of an erasure's residue
  with its administering devices (key 9); `dropped` records
  of origin 1,
  with and without a height, and of origin 2; a `retention` record of each
  state, one of state 2 whose last read is no multiple of 3,600, and one
  of state 3 with key 3; a `welcome` record deposited nowhere and one
  deposited at two peers, at one of them four times; `leave` records
  keeping items for one and for two administering devices, for the
  device member and for the person, and one acted on; `declined` records
  of a pending decline of two requests at two peers, of one whose request for the
  person was acknowledged, of a confirmed decline and of an unconfirmed
  one; `notice` records of one grant and of two, one whose taking forgot
  the held space and one whose taking put the space on the forgotten
  list; and `forgotten` records naming the grants of a device and of its
  person, one that remembers the events of two welcomes, and one a notice
  made; `key_set` records of a statement at seq 1, of one at seq 2,
  with its `prev`, and of one with two conflicts; and a `key_set_written`
  record.
  `record_refusals`: one hundred and thirty-eight
  records refused by section 3.2, each with the log key it is opened
  under, among them a moved record, another log's key or scope, an item
  that is not the address's, a claim naming another space, `dropped`
  records with a height beside origin 2 and of height 0, `state`
  records whose key 8 is empty or out of order, and `event` records with
  both keys 7 and 8, an attribution out of order, and an empty label,
  a `state` record whose key 9 is not alone, a `state` record with a key
  11, `key_set_written` records with no key 1, a key 1 of 0, a key 1
  that is a byte string and an unknown key, a `log` record of kind 5,
  `hold` records with keys 2 and 3 together, a key 2 of 2, a key 3
  that is not 32 bytes, no key 1, an unknown key and an item, `expected`
  records with no key 1, an unknown key and an item that is not a space
  ID, and `retention` records of
  an unknown state, of state 1 with a last read, of state 2 without one,
  of state 3 with a last read, of state 1 and of state 2 with key 3, of
  state 3 with a key 3 of 0 and of 2,
  with no state, and with an item that is not 32 bytes, and `welcome`
  records with no key 3, an empty welcome, an empty key 4, peers out of
  order or named twice, a peer with no `T`, a peer with no count, counts
  of 0 and of 5, and a peer named by bytes rather than text, and
  `forgotten` records with no grant, three grants, grants out of order, a
  grant that is not 32 bytes, no key 2, an empty key 3, seventeen events
  remembered, one event remembered twice, a grant remembered, an unknown
  key, an item that is not a space ID, a key 5 of 2, a key 5 beside two
  grants and a key 5 beside key 3, and `leave` records with
  neither key 1 nor key 3, with both, with no key 2, with an empty key 1,
  with 65 items, items out of order or for one device twice, an item of 1,138 bytes and
  one past 8,192, a key 3 of 2, no key 4, a member of type 2, a member ID
  of 31 bytes, and an item that is not a request ID, and `declined`
  records with no request, three requests, requests out of order, a
  member twice, an item for a device key 3 does not list, no grant, 65
  grants, no key 3 while pending, key 3 beside key 5, an item beside key
  5, no item while pending, an outcome of 3, a device whose ML-DSA-65 key
  is 1,951 bytes, devices out of order, no key 4, an item that is not
  a space ID, key 6 beside key 5, an empty key 6, nine peers, and a peer
  of 513 bytes, and `notice` records with no key 1, a space of 31 bytes,
  no grant, 65 grants, grants out of order, a grant twice, a grant of 31
  bytes, no key 3, no key 4, a key 4 that is not an unsigned integer, a
  key 5 of 0 and of 3, an unknown key, an item that is not a notice ID,
  and one of 32 bytes, and `key_set` records with no key 1, a key 1 of 0,
  a key 1 that is a byte string, no key 2, a key 2 of 31 bytes, a key 3
  at seq 1, no key 3 at seq 2, a key 3 of 31 bytes, no key 4, a key 4 of
  48 bytes, an unknown key, an empty key 5, nine conflicts, a key 5 that
  is not an array, a conflict at seq 0, a conflict of two items, one
  statement in two conflicts, a conflict's space of 31 bytes, and an
  item of 31 bytes.
- `mark`: a mark, and four refusals, each with the mark and the device ID
  it is opened with.
- `continuity`: section 3.5's nine outcomes, from agreeing head and mark to
  each kind of restore, and the modes `none` and `never-restored`.
- `after_restore`: a head with keys 4 and 5, its mark, and in which logs the
  device may sign.
- `head_revisions`: a head of this revision, which opens, and a head
  without key 6 and one of another revision, each refused as `RevisionMismatch`.
- `passkey_to_record`: from a passkey's PRF output to an opened head record.
- `held`: sections 2.8 and 3.9. `fixtures`: units.json's space, and the
  content key and key reference of its state. `records`: a `held` record
  from item and value to the sealed record, as `records` shows one;
  `record_refusals`:
  seven values refused by section 2.4, among them a 1,025-byte token and a
  65-byte stamp. `puts`: from the plaintexts of units.json's `objects`
  (one chunk; three chunks with `c` lowered to 64; empty), held puts whose
  object ID, header, chunks and locator equal those vectors byte for byte,
  with the records each commits; and two puts refused as `Changed`, the
  file changed between the passes and gone. `reseal`: chunk 1 of the three-chunk
  object sealed alone, from `plain_1`. `serves`: the three-chunk object
  served whole and chunk 1 alone, then found not held on a changed stamp,
  a changed size and a changed byte under an unchanged stamp, which only a
  serve from chunk 0 to the end finds. `receives`: the three-chunk
  object received with `k(S)`, checked by the object ID, and with the
  object key alone, checked by the digest; a changed byte refused as
  `Decrypt` at its chunk; the bytes against a locator of another digest,
  refused as `ObjectMismatch` with the object key alone; and chunks a
  writer with `k(S)` sealed under another plaintext's ID, refused as
  `ObjectMismatch` with `k(S)` and accepted with the object key alone,
  which checks only the digest.
