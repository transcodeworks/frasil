# The Loro adapter
Protocol 1. Vectors: [adapter-loro.json](vectors/adapter-loro.json).

This document specifies the adapter of type `frasil:loro`, for rich
documents held in a Loro document: the pinned Loro version, the framing of
Loro's bytes, peer IDs bound to writers, the checks, merge and rebuild,
suggestions, and the snapshot state. It implements the adapter interface of
[units.md](units.md), section 3.17, and depends on
[overview.md](overview.md), [crypto.md](crypto.md) for its label, and
[roster.md](roster.md) for capabilities.

It extends [units.md](units.md) only. A core implementation without it keeps
every unit of type `frasil:loro` and ignores its content
(`UnknownAdapter`); it neither compacts such a stream nor checks or uses its
stream snapshots.

## 1. Overview

- Loro names every operation by a **peer ID** and a counter, and treats one
  name as one operation. Each peer ID is bound to one writer, stream and
  **incarnation**, so no writer writes under another's name, and every
  replica refuses a writer's reuse of its own counters alike.
- A unit carries Loro's bytes for the writer's new operations; the checks
  read only their metadata. Loro's import is order-independent and
  idempotent, so a rebuild is a replay, and leaving a unit out undoes it.
- **Suggestions** are operations kept apart from the main document until a
  writer that is not a suggester accepts or dismisses them.

## 2. Formats

### 2.1 The pinned version

The adapter pins **Loro 1.17.0**: the Rust crate `loro` at version 1.17.0,
and the JavaScript package `loro-crdt` built from the same release. Its
binary encoding is what that release's `LoroDoc::export` produces and
`LoroDoc::import` reads, with the metadata `decode_import_blob_meta`
returns. Moving the pin is a change of this document; a release whose
encoding differs either way is a new content version (key 1).

### 2.2 Unit content

A log unit's content is a deterministic CBOR map:

| Key | Name | Value | Roles |
|---|---|---|---|
| 1 | `version` | 1 | all |
| 2 | `role` | 0 edit, 1 suggestion, 2 accept, 3 dismiss | all |
| 3 | `incarnation` | unsigned, at least 1 | 0 and 1 |
| 4 | `blob` | bytes: `LoroDoc::export(ExportMode::UpdatesInRange { spans })` of exactly the writer's operations this unit adds | 0 and 1 |
| 5 | `targets` | array of 1 to 64 event IDs, strictly ascending: the suggestions accepted or dismissed | 2 and 3 |

A map holds exactly the keys of its role. A snapshot unit's content is
empty.

### 2.3 Peer IDs

```text
peer(space, stream, author, s) =
    (SHA-256("frasil/loro-peer/v1" || space || stream || author || u64be(s))[0..8]
     read as a big-endian unsigned integer) mod (2^64 − 1)
```

`space` is the space ID, `stream` the stream ID, `author` the writer's
device ID ([events.md](events.md)), and `s` the unit's incarnation. The
reduction keeps the peer ID below 2^64 − 1, which Loro reserves.

### 2.4 The snapshot state

The `state` of a stream snapshot object ([units.md](units.md), section 2.9)
is a deterministic CBOR map:

| Key | Name | Value |
|---|---|---|
| 1 | `version` | 1 |
| 2 | `main` | bytes: `LoroDoc::export(ExportMode::Snapshot)` of the main document; when history-free, `ExportMode::ShallowSnapshot` at its current frontiers |
| 3 | `suggestions` | optional: array of `[unit ID, author, incarnation, blob]`, strictly ascending by unit ID: the open suggestions |
| 4 | `dismissed` | optional: as key 3, for the dismissed suggestions; never in a history-free state |

## 3. Procedures

### 3.1 Writing

- An **edit incarnation** begins at an edit whose incarnation is its own
  `seq`, and continues in the writer's later edits of the stream with the
  same incarnation and counters that follow on.
- A device that may have lost its own operations in the stream, such as a
  restored device that cannot fetch them, MUST begin a new incarnation, and
  MUST NOT continue one it may have lost.
- A suggestion's incarnation is its own `seq`, so each suggestion has a peer
  of its own and can be accepted alone. A suggestion re-submitted is
  therefore written again under the new unit's incarnation (section 3.4).
- A writer sets the document's peer ID (`LoroDoc::set_peer_id`) to its
  current incarnation's peer before it commits operations.
- A writer commits before it exports, so a unit's blob ends where a
  commit ends, unless the writer divides its operations as the next point
  says.
- A writer runs step 4 on each blob before it signs the unit, and keeps
  each signed unit within its limit ([units.md](units.md), section 2.1).
  When its operations break a limit of step 4, or would make a unit
  larger than that, it writes them in more than one unit of the same
  incarnation, one after another in its chain and in the order of their
  counters, each ending where one of Loro's changes ends
  (`LoroDoc::get_change`), passing step 4 and within the limit on a unit;
  Loro stores a large commit as several changes of a few kilobytes, so
  such a unit may hold part of a commit. Operations that no such division
  passes, as a change that alone breaks a limit, such as one operation
  that inserts or sets a long string, or a suggestion, which is one unit,
  are not written, and the application learns why.
- A replica places a writer's units in the order of its chain
  ([events.md](events.md), "Placement and order"), so one that holds the
  first units of such a division and not the rest applies their
  operations, the start of what the writer wrote, and the rest as they
  arrive; a unit of the division that arrives before the ones it follows
  waits unplaced. A writer that keeps the units of one division in one
  commit ([at-rest.md](at-rest.md), "Committing") leaves all of them or
  none after a failure.
- A division's units are close to the limit on a signed unit, and a sync
  message carries at most one of them ([units.md](units.md), section
  2.1), so another replica routinely holds, and shows, the start of a
  division before the rest. When the writer's device is lost after only
  the first units reached another replica, the replicas keep that start
  for good. An application whose change must land whole or not at all
  keeps it within one unit.
- A compactor runs the checks of section 3.5, "Loading a state", on the
  state it would write. A state they refuse is not written: the stream
  goes on growing by units, and the compactor reports it.

### 3.2 The checks

On a unit of type `frasil:loro`, after [units.md](units.md)'s checks, in
order:

```text
1. The content is deterministic CBOR, a map with an
   unsigned key 1, or is empty in a snapshot unit.       else Malformed
   Key 1 is 1.                                           else UnknownContentVersion
   The keys of its role, as section 2.2.                 else Malformed
2. The suggest check (section 3.4) and any registered
   capability checks.                                    else CapabilityRefused
3. Roles 0 and 1: incarnation <= the unit's seq; a
   suggestion's equals it.                               else LoroIncarnation
4. Roles 0 and 1: decode_import_blob_meta(blob), with the
   checksum checked, reads the blob, within the limits
   below, and its mode is updates, not a snapshot.       else LoroMalformed
5. Roles 0 and 1: the blob advances exactly one peer,
   peer(space, stream, author, incarnation).             else LoroForeignPeer
6. Roles 0 and 1: its counter span for that peer
   overlaps no span of the same peer in a Loro unit
   earlier in canonical order, handed over or handed
   back from the base snapshot's cover, and starts at
   or above the counter the base snapshot holds for it.  else LoroOverlap
7. Roles 2 and 3: every target is held, as a unit, as
   a unit of the base snapshot's cover, or in the base
   snapshot's key 3 or 4.                                else TargetNotHeld
```

- Step 4 reads the blob as the pinned release's build without debug
  assertions does. It also refuses a blob that Loro reads but that is laid
  out as no writer's export is, or that holds more than a unit can carry.
  In each change block of the blob (Loro's `EncodedBlock`):
  - nothing follows the Lamport timestamps in its change header, and no
    delta-of-delta column (dependency counters, Lamport timestamps, wall
    clock timestamps) sums past a signed 64-bit integer as it is read;
  - the columns of its tree positions table hold equally many entries, and
    so do those of its deletion starts table;
  - no deletion start has length 0;
  - each operation on a text whose value is `Null`, the end of a style,
    directly follows an operation of length 1 on the same text whose value
    is `MarkStart`, the style's start, and each such start is directly
    followed by its end; where a start ends a block, its end begins the
    next block of the same peer, whose counters continue the start's;
  - each style's start covers at least one position, and its end, its
    position plus its length, each read as Loro reads them, as unsigned
    32-bit integers, is below 2^32.

  In the blob's blocks together, the operations tables hold at most 2^20
  rows, the tree positions tables at most 2^20, and the deletion starts
  tables at most 2^20; and the tree positions decode to at most 2^24
  bytes.
- Loro's export ends a change header with its Lamport timestamps, refuses
  to write a delta-of-delta column whose sums overflow, writes
  each table's columns from one list of rows, writes no deletion of
  nothing, and writes a style over at least one position, its start
  and end as two consecutive operations of one commit, which it may store
  in two changes; a writer that divides its operations into units keeps
  only units that pass step 4 (section 3.1), so none it writes ends
  between a start and its end, and the next begins after both. 2^20
  is one row per byte of the largest unit ([units.md](units.md), section 2.1),
  and 2^24 sixteen bytes of position per byte. The pinned Loro expands each
  column of the tree positions and deletion starts tables before it pairs
  their entries, builds each tree position from the one before it, keeps a
  record of every operation it decodes, and panics on import at a style's
  end whose start it does not hold (section 4).
- Steps 4 to 6 read the blob's start and end version vectors. A peer is
  advanced when its end counter exceeds its start counter; its span is
  `[start, end)`.
- Step 6 orders units by canonical order, height then event ID, from each
  unit's context.
- Step 6 counts every earlier Loro unit whose content passes steps 1 and 3
  to 5, whatever step 2 and the write rule decide on it, but the units this
  unit re-submits: the unit its `resubmits` names ([units.md](units.md),
  "Re-submission"), and the one that unit's `resubmits` names, and so on,
  each counted out only where its content is byte for byte this unit's. A
  re-submission repeats the same operations under the same peer, which
  importing twice leaves unchanged (section 3.3), so a late or refused
  edit re-sent after a checkpoint or a re-grant is accepted whether or not
  the replica holds the original, at a replica that forgot it and at one
  that holds both alike. Text a writer wrote again under a new incarnation
  is another peer's, which this exemption does not reach, and which
  importing beside the original would apply twice; the writer therefore
  re-submits no unit of an incarnation it expressed again
  ([units.md](units.md), "Re-submission").
  Of two other units of one peer whose spans overlap, the later in
  canonical order is refused, wherever each arrived first; a replica that
  applied it rebuilds. Step 4 still reads each unit's blob on its own, so
  the screen sees every operation of each unit; a re-submission's are
  those of the unit it names, already screened.
- A unit the base snapshot's cover holds but its state excludes counts at
  step 6 only where the replica holds it and hands it back
  ([units.md](units.md), section 3.6). A replica that does not hold it MAY
  accept the content of a later overlapping unit that a replica holding it
  refuses as `LoroOverlap`.
- A gap between spans is not refused: Loro holds the later operations
  pending until the gap fills.
- A unit held at step 7 is checked again when a target arrives.
- Over a history-free export, an accept whose targets step 7 holds may
  still wait: section 3.5, "Behind its base".

### 3.3 Merge and rebuild

- **Apply** imports an edit's blob into the main document with
  `LoroDoc::import`, puts a suggestion in the suggestion layer, and, for an
  accept, imports its targets' blobs into the main document (section 3.4).
  Importing an operation twice changes nothing.
- **Rebuild** creates an empty `LoroDoc`, imports the settled snapshot's
  `main`, restores the suggestion layer from keys 3 and 4, then applies the
  accepted units after the cover.
- An accepted operation that depends on an operation of a refused unit, such
  as text typed after a removed member's insertion, or after a unit that a
  checkpoint left late, cannot be placed and stays pending inside Loro, at
  every replica, wherever in the document it was made: an edit depends on
  every operation its writer's document held when it was made. The replica
  reports such units (`LoroDependsOnRefused`), and so does the history it
  shows. Their operations enter the document when the refused unit's
  operations do, re-submitted by its author ([units.md](units.md),
  "Re-submission"), and not before.
- **Written again.** A writer's device writes again its own edits that
  wait so, once they cannot be placed:
  - *When.* An edit waits on the refused units its operations depend on,
    directly or through other waiting units. While the author of each of
    them can still re-submit it, being a member of the space at `write` or
    above in the device's merged view, the edit waits for them and nothing
    is written. Once the author of one of them is not a member, or is below
    `write`, the device writes the edit again, at its next upkeep.
  - *The change.* Its own operations and no other writer's, as new
    operations on the document as it is, under a fresh incarnation: an
    insertion after the nearest element before it that the document
    holds, a deletion of what the document still shows of what it
    deleted, and a key, a mark, a move and a counter's step as the edit
    made them, later than any other writer set while the edit waited.
    Edits of several incarnations are written again in the order they were
    written, under one incarnation, so that the writer's own text keeps
    its order. What has no place, as an operation inside a container or
    under a tree node that only another writer's refused or waiting
    operation made, is left out, and the application learns which.
  - *The withdrawal.* The waiting edits apply if the refused units'
    operations return, as when their author is granted again or a refusal
    is voided, and the change would then be in the document twice. So
    before the change, in the same commit and the writer's chain, the
    device writes a withdrawal of the waiting edits: an edit, under an
    incarnation of its own, made at the version just after their
    operations, that deletes the characters, list items and tree nodes
    they inserted that the change written again makes again, and takes
    back each counter's step. One withdrawal covers the waiting
    incarnations that wait on the same refused units, which apply
    together. The withdrawal depends on the waiting operations and on
    nothing written since, so it waits with them and applies with them,
    and a replica that holds the change holds its withdrawal. The
    reverse does not hold: a removal of the writer whose author held the
    withdrawal and not the change leaves the withdrawal accepted and
    refuses the change. When the refused units' operations return, the
    withdrawal applies with them, and the writer's operations are then in
    the document in neither form.
    What the waiting edits deleted needs none, since deleting twice
    deletes once.
    What they set, a map key, a mark or an item's value, is not taken
    back: it returns with them, and Loro orders it against later values
    by its Lamport time, which is above the change written again and may
    be above values set after it.
  - *Once.* The writer records each incarnation it wrote again
    ([at-rest.md](at-rest.md), the `state` record's key 8) in the commit
    of the first of those units, and never writes it again, nor
    re-submits a unit of it. A withdrawal, which is an edit that depends
    directly on an operation of an incarnation written again, is never
    written again: it stays waiting, and is re-submitted as any unit if
    it is refused or late. The waiting edits and their withdrawal stay
    out of the document, and are reported so (`LoroDependsOnRefused`),
    after the change is written again: what they wrote is in the document
    as the units that wrote it again.
  - *What stays waiting.* An edit whose operations the device cannot read,
    as when it dropped the body of the late unit they rest on
    ([roster.md](roster.md), section 3.15.6), and one whose waiting
    operations are not one change after another of one incarnation alone.
    Their operations enter the document if the refused unit's do. The
    edits of a document whose writing again fails wait too; the
    application learns of it, and the device tries again once it is
    opened again.
  - *Lent documents.* The incarnation lent now is not written again by
    this rule: its holder expresses its operations itself
    ([units.md](units.md), "Re-submission").

  At every replica that accepts the withdrawal and the change, in
  whatever order units arrive, the writer's own operations then show
  once: as written again while the refused units' operations are away,
  and as written again beside the returned operations, with the waiting
  edits withdrawn, once they return. Where
  the change written again lands among text written beside it is Loro's
  order of concurrent insertions, which may differ from where the waiting
  edit was. What other writers did to the waiting edits' own elements is
  their own waiting edits, which their devices write again by the same
  rule, and has no place in the change written again: a deletion or a
  replacement of the waiting text leaves the text written again as it is,
  and text typed inside a list item, under a tree node or in a container
  that the waiting edit made is left out. When the refused units'
  operations return after the change was written again, those operations
  apply to the waiting edits' elements, which are withdrawn: text typed
  inside a list item or under a tree node the waiting edit made is
  deleted with it, and a container made as a map key's value is the
  waiting edit's again, so what was written in the one made again leaves
  the document.

### 3.4 Suggestions

- The **suggestion layer** holds the stream's suggestion units whose
  content is accepted ([units.md](units.md), section 3.17). Their operations
  enter the main document only through an accept. An application shows one
  on a fork of the main document (`LoroDoc::fork`) with it imported.
- A suggestion is **open** while no applied accept or dismiss names it,
  **dismissed** while only dismisses name it, and part of the main document
  once an accept names it, whatever the order in which they arrive or were
  written.
- **Accept** imports each target's blob into the main document as it is,
  under the suggester's peer. A target that is not in the layer is ignored,
  but over a history-free export (section 3.5, "Behind its base").
- **The `suggest` check.** A writer narrowed by `suggest` writes only role
  1, and no snapshot unit, a seed included. Anything else from it is
  `CapabilityRefused`.
- **A suggestion written again.** A unit that re-submits a suggestion
  ([units.md](units.md), "Re-submission", "Content tied to its unit")
  cannot repeat its content, which step 3 of section 3.2 refuses at
  another `seq`. Its writer writes the same change again as the new
  unit's own suggestion: it imports the suggestion's blob into a fork of
  the main document as it holds it, takes `LoroDoc::diff` of the fork
  against the main document, and applies it (`apply_diff`) under the new
  unit's incarnation, as section 3.6 re-applies a late write. The content
  passes section 3.2 as any suggestion's. While the main document lacks
  an operation the suggestion depends on, the writer writes nothing yet;
  where the change makes nothing in the main document as it is, as a
  deletion of text since deleted, it writes nothing. The new operations are
  another peer's than the earlier suggestion's, so step 6 counts nothing
  out for them, and a refused suggestion is in no layer.

### 3.5 Compaction and history-free export

- **Compaction** exports the main document with its history, so that units
  concurrent with the cut still merge, and keeps open and dismissed
  suggestions, so that an accept concurrent with a compacted dismiss imports
  the suggestion at every replica.
- **History-free export** is a shallow snapshot at the current frontiers,
  with no suggestion, since suggestions depend on the history it drops.
  An export that the checks of "Loading a state" below refuse is refused
  ([units.md](units.md), section 3.17, item 5), as a compactor writes no
  such state. A
  replica whose stream stands on one and meets an accept of a suggestion it
  does not hold asks for a fresh export ([units.md](units.md), section
  3.8), as "Behind its base" says.
- **Behind its base.** Over a history-free state, the pinned Loro refuses
  to import an accepted unit whose operations depend on operations before
  the export's cut, written by a branch concurrent with it
  (`LoroDoc::import` fails). Such a unit is not applied, nor is an
  imported unit whose operations wait inside Loro on its operations,
  directly or through another such unit; their content waits, and the
  stream is behind its base ([units.md](units.md), 3.8
  Rebuilds, "A document behind its base"). A blob Loro panicked in is not
  one.

  A history-free export, the state of a space snapshot's stream entry
  ([units.md](units.md), section 3.8), holds no suggestion, and does not
  say which suggestions of its cover its `main` holds, accepted before its
  cut, and which it left out, open or dismissed there. So over an export a
  target of an accept is in reach only as a suggestion unit handed over
  after the cover. An accept with a target out of reach is not applied,
  whether or not step 7 holds that target as a unit of the cover: none of
  its targets enters the main document, its content waits, and the stream
  is behind its base. So is an imported unit whose operations wait inside
  Loro on operations that no unit handed over holds, while such an accept
  waits: it was written over the accepted text. An accept of a suggestion
  the export's `main` already holds waits the same way, and what the
  stream shows does not change when the fresh export comes. A dismiss
  names no operations, so one whose targets are held applies and leaves
  the stream where it was.

  An accept that the export's cover holds and that the replica hands over
  all the same, as the export's entry lists it in `excluded`, waited where
  the export was made: its target was not held there either, so the
  export left nothing of it out. Over that export it waits at step 7, as
  it does there, and the stream is not behind its base for it.

  A compaction, a snapshot unit's state, keeps in key 3 or 4 every
  suggestion its compactor's state holds that was not accepted inside the
  cover. One made over an export is history-free, and keeps no suggestion
  that export left out. A replica that started from a space snapshot
  ([units.md](units.md), section 3.10) treats a history-free compaction it
  loads as an export in all of the above, with the suggestions of its keys
  3 and 4 in reach as well. A replica that did not start from one uses a
  compaction of a cover it holds only once it matches ("Checking a
  snapshot" below), and never asks for a fresh export: over a compaction,
  a target of the cover that is in neither key was accepted inside the
  cover and its operations are in `main`. The target is ignored as section
  3.4 says, the accept applies, and the stream is not behind its base for
  it.

  A fresh export holds everything an earlier state holds and the
  content of at least one of those units when its main document's version
  vector (`LoroDoc::oplog_vv`), after the units after its cover are
  applied, holds for every peer at least the counters of the earlier main
  document's version vector, and the end of the span of at least one of
  those units, while each other of those units is behind the fresh
  export too. An accept that waited carries no operations of its own:
  the fresh export settles it when its cover holds the accept. Its state
  includes the accept, with what the accept brought in, or excludes it,
  and the accept then waits at step 7 as above. For
  an export taken again at open, over the state rebuilt
  without it, an imported unit of that state whose span the fresh
  export's version vector does not hold may be behind the fresh export
  instead, and the counters of the earlier state's own base are held.
- **Checking a snapshot** ([units.md](units.md), section 3.6): a replica that
  holds the cover rebuilds from the units the snapshot includes. The
  snapshot matches when both main documents have the same version vector
  (`LoroDoc::oplog_vv`) and value (`LoroDoc::get_deep_value`), and both
  layers hold the same suggestions.
- **Loading a state.** A state is at most 2^28 bytes. Its `main` is read
  as the pinned release's build without debug assertions reads it, before
  Loro reads it, and is refused when Loro would not read it, or when it is
  laid out as no export of the pinned Loro is, or breaks a limit:
  - the envelope's mode is a snapshot, and its body is exactly three
    sections, each a little-endian u32 length and that many bytes: the
    change store, the state store (or `E`, none), and the shallow root's
    state store, each empty or a key-value table (`loro-kv-store`'s
    SSTable);
  - each table is laid out as the pinned Loro writes one: its magic,
    version 0, and a block index of at most as many blocks as its bytes
    hold, ending in its checksum, whose blocks lie in order inside the
    table; each block is stored as it is or as one LZ4 frame of
    independent blocks with no checksum, content size or dictionary, and
    nothing after its end mark; each block reads as the pinned Loro reads
    it, its keys strictly ascending, non-empty, and matching the index,
    and no value empty;
  - the blocks of all three tables decompress to at most 2^28 bytes in
    all, and to at most 256 times the length of `main`;
  - the change store holds only the keys `vv`, `sv` (version vectors),
    `fr`, `sf` (frontiers), each read to its end, and 12-byte change block
    IDs; each change block is named by its first peer and first counter,
    lies past the end of the block of the same peer before it, and passes
    step 4 of section 3.2 as a blob of that one block would, its limits
    included; a style's start and end follow each other across the blocks
    of a peer as section 3.2 says, except that the first block of a peer
    may begin with a style's end whose ID is one of the shallow root's
    frontiers (`sf`);
  - in the change store together, the operations tables hold at most
    2^20 rows or one per byte of `main`, whichever is more, and so do the
    tree positions and the deletion starts tables; the tree positions
    decode to at most 2^24 bytes or sixteen per byte of `main`, whichever
    is more;
  - each state store holds only the key `fr` (frontiers) and container
    IDs; each container's state begins with its type, the key's type, its
    depth and its parent, as Loro writes them, and a text's begins its
    value with its text, in UTF-8;
  - past its value, a text's, a list's and a movable list's state, and a
    tree's, holds its peer table, as many 8-byte peer IDs as its LEB128
    count says, then its columnar tables as the pinned Loro writes them:
    a text's spans (a field count of 3, then 4 columns); a list's IDs (1
    field of 3 columns); a movable list's items, list item IDs, element
    IDs and last set IDs (4 fields of 3, 3, 2 and 2 columns); a tree's
    node IDs and nodes (4 fields: 2 columns, 5 columns, then its
    fractional indexes and one more byte string). A list's and a movable
    list's value is read to its end as Loro reads it to find the peer
    table. Each run-length column is read run by run, and is not
    expanded: a run's count is at most 10^9, and a column ends with its
    bytes. A tree's fractional indexes are tree positions, read as step 4
    of section 3.2 reads them;
  - in the state stores together, the tables' rows, each table's rows
    being the entries of its longest column, are at most 2^20 or one per
    byte of `main`, whichever is more, and so are the trees' fractional
    indexes, which decode to at most 2^24 bytes or sixteen per byte of
    `main`, whichever is more.

  The pinned Loro reads the state store lazily, a container at a time:
  its value when the container is first read, and its tables when the
  container is first changed or its state first asked for. It panics
  where it finds a container's state that does not decode. An
  implementation that can catch a panic reads every container's value and
  every container's state of the state store as it loads the state, so
  that such a panic refuses the state.
- A history-free export keeps the operation at each of its frontiers and
  drops the history before it, so a peer whose last operation was a
  style's end keeps that end alone, its start in the shallow root's state.
  The pinned Loro builds the state at those frontiers from the shallow
  root's state store and applies none of the operations at them, so it
  never applies such an end; every other end without its start is
  refused.
- 2^28 bytes is what a replica holds whole and decodes, a browser
  included. An LZ4 frame expands up to about 255 times its bytes, and the
  pinned Loro decompresses a block before it checks its length and panics
  on a block it cannot read once it has accepted the table. Each per-store
  limit is the limit of section 3.2 for one unit, or as many rows per byte
  as section 3.2 allows a unit, whichever is more; the pinned Loro splits
  changes into blocks of a few kilobytes as it stores them. Every other rule
  refuses only layouts that no export of the pinned Loro writes.
- A state that does not decode, or whose `main` the pinned Loro does not
  import, or that the checks above refuse, is `Malformed`: the replica
  reports `BadCompaction` and never uses it. A compactor writes no state
  that they refuse (section 3.1), so a state over a limit is a writer's
  error, and the restore it leads to (units.md, section 3.6) keeps the
  units of its cover.

### 3.6 Re-applying a late write

Only [ext-restricted-spaces.md](ext-restricted-spaces.md) calls `reapply`.
The re-applier imports the late write into a fork of the original document,
takes `LoroDoc::diff` of the fork against the original at the late write's
dependencies, and applies it (`apply_diff`) to the moved document under a
new incarnation that begins at the re-applier's unit, whose incarnation is
that unit's `seq`. The result is the re-applier's own edit.

### 3.7 Error classes

Each class here concerns content only; the unit's verdict stands.

| Class | Meaning | Sort |
|---|---|---|
| `LoroIncarnation` | an incarnation above the unit's `seq`, or a suggestion's other than its `seq` | report: content refused |
| `LoroMalformed` | a blob the pinned Loro does not read, or a snapshot blob | report: content refused |
| `LoroForeignPeer` | a blob that advances another peer, or more than one | report: content refused |
| `LoroOverlap` | counters that an earlier unit or the base snapshot already holds | report: content refused |
| `TargetNotHeld` | an accept or dismiss naming a target not yet held | pending: its content waits; the unit's verdict stands |
| `LoroDependsOnRefused` | an accepted unit whose operations wait on a refused unit's | report |

It also uses `Malformed`, `UnknownContentVersion`,
`CapabilityRefused` and `BadCompaction` as [overview.md](overview.md) and
[units.md](units.md) define them.

## 4. Security considerations

- **Bound peer IDs** make a Loro document safe to share with writers who may
  lie. Without them, a writer could write under another's peer ID, and each
  replica would keep whichever copy arrived first.
- **A suggester** holds the keys and the upload key, and a peer cannot tell
  its units from a full writer's. Only the `suggest` check keeps its
  operations out of the main document, at every replica. It refuses the
  suggester's snapshot units too, so a suggester cannot compact a stream
  into a state of its own; replicas that find such a snapshot unit cancel
  its collection with a restore ([units.md](units.md), section 3.6). Its
  suggestions are visible to every member.
- **Strict removal** costs content built on refused content: it stays
  pending after a rebuild until its writer's device writes it again
  (section 3.3, "Written again"), and the application shows what was left
  out. Content built on a unit that a checkpoint left late is out of the
  document at every replica while the late unit's author stays away and
  can still re-submit it, and it is written again only by its own
  writer's device: a writer whose device does not come back leaves its
  own edits over such a unit out of the document for good.
- **A lied stub height** changes canonical order among units, and so which
  of two overlapping units of one writer is refused. It changes nothing
  beyond that writer's own operations.
- **Decoding a blob costs its readers.** Loro's columns are run-length
  encoded: a run of a billion entries takes a few bytes, and some
  operations take none of their own. Any writer or suggester can send a
  blob, and every replica decodes it. Step 4's limits keep what decoding
  takes within a fixed multiple of the largest unit, and its layout rules
  keep the pinned Loro's known panics on import out of reach where a panic
  cannot be caught, as in a browser. An implementation applies them before
  Loro reads the blob, since the pinned decoder reserves memory before it
  checks what it reads.
- **Decoding a snapshot state costs every replica that loads it.** Any
  writer that compacts can write one, and a state is an object that may be
  far larger than a unit. Section 3.5's limits keep a state's `main` within
  what a replica holds, keep its decompression within a fixed multiple of
  its bytes, and keep what its change store and its container states'
  tables decode to within a fixed multiple of its bytes, as for units.
  A container state's tables are read only as far as their rows, the
  runs of their columns and a tree's fractional indexes: a map's and a
  counter's state, and the rest of each table, are left to Loro, which
  checks them as it decodes and builds nothing past what the rows
  allow. Where panics unwind, reading every container's value and state
  at load turns Loro's panics on them into a refused state; where a panic
  aborts, one the screen does not foresee still aborts.

## 5. Test vectors

[adapter-loro.json](vectors/adapter-loro.json). Blobs are opaque
stand-ins, and each check takes the blob's start and end counters as input;
an implementation adds Loro round trips of its own.

- `parameters`: the pinned version, and the space and stream used.
- `peer_ids`: three peers, with the digest, its first 8 bytes as an
  integer, and the reduction.
- `contents`: one content of each role, byte for byte.
- `checks`: seventeen runs of section 3.2 with their verdicts: an edit that
  continues its incarnation; a gap; an overlap with an earlier unit and with
  the base snapshot; another writer's peer; two peers; a snapshot blob; an
  unreadable blob; an incarnation after its `seq`; a suggestion at and not
  at its own `seq`; a suggester's edit; an accept of a suggestion not held;
  an accept and a dismiss; a suggester's accept and dismiss.
- `content_refusals`: five contents refused at step 1, with their classes.
- `snapshot_state`: a state with an open suggestion, and a compacted state
  with a dismissed one.
- `compaction_checks`: the `suggest` check on a snapshot unit from a full
  writer, from a suggester (`CapabilityRefused`), and from a writer granted
  `suggest` with mode `extends`.
