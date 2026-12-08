# Unhosted spaces
Protocol 1. Vectors: [ext-unhosted-spaces.json](vectors/ext-unhosted-spaces.json).

This extension specifies the **unhosted space**: a space that no always-on
peer hosts. Its members' devices sync it among themselves over member
connections, and no client presents it to a peer or stores anything of it
there ([roster.md](roster.md), "The space descriptor"). Descriptor key 5
marks a space unhosted, from its genesis and for good.

It extends [roster.md](roster.md) (descriptor key 5),
[transport.md](transport.md) (what a device presents to a peer, deposits in
a peer's mailbox and does on its own removal), [units.md](units.md)
(durability), [at-rest.md](at-rest.md) (retention),
[admission.md](admission.md) (the routes of admission, the welcome and
leave requests),
[peers.md](peers.md) (erasure and credentials requests) and
[identity.md](identity.md) (recovery entries), and, where an
implementation has them, [ext-space-files.md](ext-space-files.md),
[ext-invite-links.md](ext-invite-links.md),
[ext-libraries.md](ext-libraries.md),
[ext-restricted-spaces.md](ext-restricted-spaces.md),
[ext-ephemeral.md](ext-ephemeral.md),
[ext-deposit-tokens.md](ext-deposit-tokens.md) and
[adapter-blobs.md](adapter-blobs.md) (references). It uses
[overview.md](overview.md)'s conventions. A peer implements nothing of it:
the descriptor travels sealed, and no client shows the space to a peer.

**A core implementation that lacks this extension:**

| What this document defines | A core implementation |
|---|---|
| Descriptor key 5 | reads the descriptor as a later document's ([roster.md](roster.md), "The space descriptor"): holds every event of the space after the genesis as `ExtensionRequired`, signs nothing in it, and tells the application that the space needs a version it lacks. The grant that would admit it is held, and accepting a grant needs it valid ([admission.md](admission.md), "Accepting a grant"), so it is never admitted. It still recognises the key as the mark, as roster.md asks of every client |
| A grant of an unhosted space | never counts (`GrantOfReserved`), as at every implementation |
| The client's rule (section 3.2) | applies it to a space whose genesis carries key 5, as roster.md asks of every client: it presents nothing of the space to a peer. Section 4, "Clients that lack the rule", says what a client that lacks that rule does |
| The class `Unhosted` | never raises it |

## 1. Overview

- An application makes a space unhosted when it creates it, for data that
  must sync between devices and never reach a server: two people in one
  session, one person's own devices, devices on a network with no internet
  access, an application that names an iroh relay and no always-on peer,
  or a space of large files that must stay on devices even though the
  same device uses a peer for its other spaces.
- The mark is in the genesis's descriptor, so it never changes, and every
  member reads it from the space itself. A peer cannot read it: the
  descriptor is sealed. The rule is therefore the clients': no client
  presents the space to a peer, stores anything of it there, deposits
  anything of it in a peer's mailbox, or names a peer in a welcome to it. Each device applies the rule from its own
  store, on every connection to a peer, including one it opens only to use
  a mailbox.
- Members reach each other as members with no peer do
  ([transport.md](transport.md), "The iroh binding"): on a local network,
  at the tickets they kept from earlier connections, and through iroh
  relays. A relay forwards packets and stores nothing
  ([rationale.md](rationale.md), "A relay is not a mailbox"), so this
  document leaves relays as transport.md has them.
- What needs a peer is refused at once with `Unhosted`, before anything is
  signed or sent (section 3.8). Admission works nearby, for a person's new
  device on a direct connection, and by a grant whose welcome is handed
  over a member connection.
- Durability, retention, leaving and erasure follow the core documents'
  rules for a space with no always-on peer, decided from the mark, never
  from what the device has heard since it opened.
- An unhosted space is never a member of another space: no grant of it
  counts ([roster.md](roster.md), section 3.3). It is never a restricted
  space or a carve-out, and never becomes hosted. A client that implements
  this document makes neither under it (section 3.1).

## 2. Formats

### 2.1 The descriptor key

| Key | Field | Value |
|---|---|---|
| 5 | `unhosted` | 1: no always-on peer hosts the space |

- Key 5 sits beside keys 1 and 4 of [roster.md](roster.md)'s descriptor,
  and beside neither key 2 nor key 3. A descriptor that carries key 5 with
  key 2 is a later document's: an implementation of this document reads
  it as roster.md says of a descriptor it lacks, and holds the space.
- Keys from 6 stay reserved for later documents (roster.md, "The space
  descriptor"). A descriptor that carries one, with or without key 5, is a
  later document's at an implementation of this document too.
- An implementation of this document reads a descriptor by roster.md's
  "Reading a descriptor or a policy" with step 3 widened:

```text
3'. A descriptor: every key an unsigned integer; key 2, when present, an
    unsigned integer from 1. A key 2 from 3, a key from 6, or key 5 with
    key 2, is a later document's: read nothing more, and hold the space.
    Otherwise keys 1 to 5 only; key 3 present exactly when key 2 is, and
    32 bytes; key 4, when present, text of 1 to 255 bytes; key 5, when
    present, the unsigned integer 1.                          else Malformed
```

The genesis is otherwise roster.md's, and so is every event of the space.

### 2.2 Error class

| Class | When | Sort |
|---|---|---|
| `Unhosted` | a call that needs an always-on peer, in an unhosted space (section 3.8), or a restricted space or carve-out of one (section 3.1) | the client's refusal: nothing was signed, sent or kept |

## 3. Procedures

### 3.1 Creating

A client creates an unhosted space as it creates any space
([roster.md](roster.md), "The genesis"), with key 5 in its descriptor and
no key 2. It MUST NOT write key 5 beside key 2, and refuses with
`Unhosted`:

- a restricted space or a carve-out that would be unhosted;
- a restricted space under an unhosted space, which would be hosted while
  its parent is not, and a carve-out of a document of an unhosted space,
  which grants that space, a grant that never counts
  ([ext-restricted-spaces.md](ext-restricted-spaces.md)).

These are the creator's rules, which only a client that implements this
document keeps: one that lacks it, or breaks it, can still create a
restricted space under an unhosted space, and members judge that space by
ext-restricted-spaces.md alone. Such a space is hosted, and the rule of
section 3.2 does not cover it.

Nothing turns a hosted space into an unhosted one, or the reverse: an
application that wants a space's content elsewhere copies it into a new
space.

### 3.2 The client's rule

A device **knows** that a space is unhosted once it holds the space's
genesis and has read key 5 in its descriptor. It reads the mark from the
genesis itself, not from a resolution of the space, and keeps the genesis
at rest with the log, so it knows again after every restart before it
presents anything. A device that holds the genesis but cannot open its
roster part treats the space as unhosted until it can, unless it follows
the space by a route that fetches it from peers ("Before the genesis",
below). Once the device has read the genesis, its mark alone decides: a
welcome's key 10 then changes nothing, and a space that stays though its
welcome was refused ([admission.md](admission.md), "Taking a welcome") is
shown to peers exactly when its genesis lacks key 5. A device that
knows, or treats, a space as unhosted, on every connection to a peer,
whatever the connection was opened for:

1. MUST NOT present a credential of the space ([transport.md](transport.md),
   "Presenting credentials": the read credential, the upload key, an
   administrator pseudonym or a fetch key), so a peer never learns the
   space ID from it, nor links the space to the others presented on the
   connection; this holds for an administration connection too
   ([peers.md](peers.md), "Administration connections"), which it never
   opens for the space;
2. MUST NOT store an event, object or chunk of the space at a peer, send a
   `LibraryAttach` for it ([ext-libraries.md](ext-libraries.md)), spend on
   it a ticket it holds for creating spaces, or register a recovery entry
   for it ([identity.md](identity.md), "Fetch keys and recovery entries");
3. MUST NOT deposit in a peer's mailbox an item of the space: a welcome to
   it (section 3.3), a leave request or its acknowledgement, a welcome
   request or an access request ([admission.md](admission.md)),
   or an invite link's drop ([ext-invite-links.md](ext-invite-links.md));
4. MUST NOT relay an ephemeral frame of the space through a peer
   ([ext-ephemeral.md](ext-ephemeral.md)), or draw a deposit token as one
   of its writers ([ext-deposit-tokens.md](ext-deposit-tokens.md)).

The device applies the rule each time it would present, create, store,
sync, attach to a library, deposit or draw for the space, not only when a
connection opens: a space whose mark it reads while a connection carries
it leaves that connection at once, and nothing more of it is sent there.

**Before the genesis.** A welcome that carries key 10 tells the device
that its space is unhosted before the genesis does: it presents nothing of
the space, whatever the route. Otherwise, until it has read the genesis,
a device presents a space it follows only on a route that fetches the
space from peers:

| Route | Where the genesis comes from | What the device presents before it |
|---|---|---|
| A nearby code or a setup code ([admission.md](admission.md), "Nearby pairing", "Setup") | the connection that admits it | nothing |
| A person's new device on a direct connection ("A person's new device") | that connection | nothing |
| A welcome handed over a member connection ("Welcomes") that carries key 10 or names no peer | that connection | nothing |
| A welcome handed over a member connection without key 10 that names peers (key 8) | that connection, and the peers the welcome names | the state its wrap holds, to those peers |
| A space file ([ext-space-files.md](ext-space-files.md)) | the file | nothing |
| A welcome collected from the device's mailbox at a peer, a code exchanged through a peer's exchange mailbox, a person's new device admitted through a peer | the peers the welcome names | the state its wrap holds, to those peers |
| An invite link's drop ([ext-invite-links.md](ext-invite-links.md)) | the peers that keep the drop | the fetch key the drop gives |
| Recovery ([identity.md](identity.md), "Recovery") | the peers that hold its recovery entries | the fetch key the entry gives |

The device keeps at rest that it follows a space by a route that fetches
it from peers until it reads the mark ([at-rest.md](at-rest.md),
"Tables", `state` key 10), so that after a restart it presents the space
to them again as before. A route that fetches from peers reveals the
space ID to the peers it fetches from before the device can read the
mark. No such route leads to an
unhosted space from a device that implements this document: it deposits
no welcome to one at a peer and admits through no peer (sections 3.3 and
3.8), sets key 10 and names no peer in every welcome to one, makes no
invite link of one, and registers no recovery entry for one. A device that reaches an
unhosted space by such a route anyway, from a sender that broke this
document, applies the rule from the moment it reads the genesis, and
refuses the welcome that brought it (`MarkMismatch`). A claimant of an
invite link of one refuses the claim with `Unhosted` (section 3.8) as
soon as it reads the mark, whether or not the invite entry has arrived
([ext-invite-links.md](ext-invite-links.md), "Claiming", steps 4 to 10):
it signs no successor, hands its list to no one, and forgets the space
([at-rest.md](at-rest.md), "Forgetting a log, and re-keying"), so that
it neither follows the space nor keeps anything of it.

The space syncs on member connections as any space does
([transport.md](transport.md), "The member handshake: the offer", and
[units.md](units.md), "Sync"). Skeleton events travel between members as
peers.md, "Between members", says, and nothing waits for a peer: a
checkpoint vote waits for no peer's acknowledgement
([peers.md](peers.md), "The administrator's duties"), an administrator's
client sends no credentials request ([peers.md](peers.md), "Credentials
requests"), and a record object goes to no peer.

### 3.3 Admission and welcomes

An unhosted space admits:

- by a nearby code ([admission.md](admission.md), "Nearby pairing") and a
  setup code ("Setup"), whose Result carries the welcome and whose
  connection carries the newcomer's snapshot;
- a person's new device on a direct connection ("A person's new device");
- by a grant that needs no code, of a device or of a person ("A member of
  another space", and "A person that joins a space"), whose welcome is
  handed over a member connection;
- a guest in a session with no peer ([ext-guests.md](ext-guests.md)).

**Welcomes.** A welcome to an unhosted space carries key 10, `unhosted`
([admission.md](admission.md), "The welcome"), which its signer sets from
the genesis's descriptor for every unhosted space, and names no peer: key
8 is the empty array. A client that reads welcome keys 1 to 9 only
refuses the welcome and never follows the space.
A person's new device on a direct connection takes the welcomes of
unhosted spaces after all others, so that such a client takes every
hosted space before it refuses the first unhosted one. A newcomer that
reads the genesis and finds that key 10 disagrees with it refuses the
welcome (`MarkMismatch`). Its signer keeps it as a waiting welcome
([admission.md](admission.md), "A welcome that waits") and hands it over a
member connection only; it deposits it at no peer, so the waiting
welcome's deposits never start. The newcomer of a code or setup exchange
takes its snapshot on the connection that admits it, and a newcomer that
finds none asks a member ([admission.md](admission.md), "The newcomer's
snapshot"): nothing is left at a peer for it.

A person's new device admitted through a peer ([admission.md](admission.md),
"A person's new device") is welcomed through that peer to the person's
hosted spaces alone. The approver leaves the unhosted ones out of what it
sends there, and welcomes the new device to them over a member connection,
as for a grant of a person.

### 3.4 Durability

In an unhosted space a device counts its own event durable once another
member's device has acknowledged it ([units.md](units.md), "Heads,
acknowledgements and durability"): any device that reaches the space but
this one, at any level, a device of the same person included. This is the
rule of a space with no always-on peer, and the mark decides it: neither
an acknowledgement of a peer, which no peer can make, nor what the device
has heard since it opened changes it. A device that sees a member lack an
event that member acknowledged reports `RolledBack`, and counts the event
not durable until a member acknowledges it again.

### 3.5 Retention

An object this device put stays of state 3 ([at-rest.md](at-rest.md),
"Retention") in an unhosted space, since no peer will hold it: it stays
until the application drops it, or until no unit names it ("A put object
that no unit names"). A member's acknowledgement of a unit that names the
object, or a member's `ObjectHave` for it, releases nothing: a member
announces what it holds and promises to keep nothing
([units.md](units.md), "Sync").

A device MUST let the application drop such an object, and an object of a
unit not yet durable, whatever peers it has heard of: at-rest.md's "What
is never dropped" leaves the choice to the application in a space with no
always-on peer, and an unhosted space has none. Hints of peers the device
kept for the space say nothing here; a device keeps none for an unhosted
space, and ignores any it holds.

### 3.6 Leaving

**A removal another device signs.** A removed device learns of its
removal only from a member, since no peer holds the space. In an unhosted
space a member that signs or stores the removal sends its space events on
each attach of the space, before its re-check, so that a device whose
membership they end receives them before its `Detach`; after that
`Detach` it keeps the connection open for at most 5 seconds, until the
other side closes it, so that what it sent reaches the other side; when
the other side has not closed it by then, and nothing is attached or
offered on it, it closes it with `done`, which takes at most 3 seconds
more ([transport.md](transport.md), 3.16 The iroh binding): an attach
made meanwhile keeps the connection open. Whenever a member's re-check
detaches a device for a membership that ended, the member first sends on
that attach, for at most 5 seconds, each space event it holds that the
device lacks as far as the head exchange there shows. A device that the
other side detaches with `membership_ended` from an unhosted space whose
removal it does not yet hold keeps taking `Events` and `Ack` from that
attach's sync stream, for at most 5 seconds, until it holds the removal;
it judges them as any. When nothing else is attached or offered on the
connection then, it closes the connection with `done` as the end that
the other side's `Detach` detached. A member that a device whose
membership ended attaches to later, on a fresh attach, holds it in
probation ([transport.md](transport.md), "The roster check") for at most
5 seconds instead of detaching it at once: it serves it the space events
that probation serves, its removal among them, and detaches it with
`membership_ended` once the time has passed, unless the device detached
itself first on reading its removal. A removed device that meets no member
again keeps the space as it was, and learns nothing.

**An administrator** leaves by its own removal, as in any space. In an
unhosted space only a member can hold that removal, so transport.md's
re-check changes for it. A **holder** is a device, other than the leaving
one, that the space still grants once the removal takes effect: another
device of the leaving device's person is none when the leave removes the
person ([roster.md](roster.md), "The event alone").

- The leaving device MUST NOT sign its removal unless a member connection
  holds an admitted attach of the space with a holder; it refuses with
  `Unhosted` otherwise, signs nothing, and keeps the space.
- Once it has signed, it is no member: it signs nothing more in the space.
  It keeps each attach of the space, instead of detaching at once, until
  a holder has acknowledged its removal and for at most 30 seconds after
  it learned of the removal, so that the removal reaches the holder there
  as any event does. A removal another device signed detaches at once, as
  in any space. The device reads that it is leaving from its log, a
  removal of itself that it signed and that no holder has acknowledged,
  so after a restart it keeps each attach of the space the same way, each
  for at most 30 seconds after the attach learned of the removal.
- A member that stores a removal of the device at the other end of an
  attach acknowledges it on that attach before it detaches that device,
  and then keeps the connection open for at most 5 seconds, as above; the
  leaving device takes that `Ack` from the attach's sync stream even when
  it reads the member's `Detach`, on the control stream, first. The `Ack`
  travels only once the member has read the device's `Admit` for the
  attach ([transport.md](transport.md), "Sync, head statements, list
  events and adapter sync"). So that it goes, a member whose check finds
  the device out by a removal the device signed itself holds it in
  probation instead of detaching it, for at most 5 seconds from the check
  that first found it out: as when the device's `Admit` arrives after its
  removal, and on an attach the device makes after the member came to
  hold the removal. The `Ack` goes in probation too, once the member has
  read the device's `Admit`.
- The leaving device forgets the space once a holder's acknowledgement
  covers its last event in the space, its removal. An acknowledgement of
  a device that is no holder does not count, though it makes the removal
  durable (section 3.4). If no holder's comes within the 30 seconds, the
  device reports the failure and keeps the space, in which it no longer
  writes; leaving again waits the same way, and finishes once a holder
  has acknowledged the removal.

**A member that does not administer** leaves by a leave request
([admission.md](admission.md), "Leave requests"), which reaches an
administering device over a member connection: the leaver hands each
sealed item over each member connection with the administering device it
is sealed to, and with [ext-ephemeral.md](ext-ephemeral.md) also sends the
request as an ephemeral message to those connected then. Nothing is
deposited, and the administering device's acknowledgement comes back over
a member connection too (admission.md, "The answer"). The leaver keeps
its items at rest in the commit that records `Left`, so it needs no
administering device connected when it leaves: it hands them over on each
member connection with one that opens later, until the request is
answered, the leaver holds its removal, or 30 days have passed. Neither
its own restart nor an administering device's loses the request: an
administering device that keeps no waiting request at rest and restarts
before its rank delay has passed takes it again on their next member
connection, its delay counted from then. The client reports a failure,
and signs and records nothing, only when it can seal the request to no
administering device, or has no later way to send it: a device that can
open no member connection, and a guest with nothing at rest
([ext-guests.md](ext-guests.md)), which keeps no item, leave only while an
administering device is connected to take the request as an ephemeral
message. From then on the member seals nothing in the space (admission.md,
`Left`); if no administrator removes it, it forgets the space.

### 3.7 Erasure

An erasure ([peers.md](peers.md), "Erasure") executes at peers, and an
unhosted space has none. A device that erases an unhosted space signs the
erasure as in any space and hands it to the members connected at that
moment as any event: it waits until one of them has acknowledged it, for
at most 5 seconds, and not at all when none is connected. It then drops
the space, as a replica drops a space it holds an erasure of
([peers.md](peers.md), "At replicas"). It keeps no residue ("A device's
own erasure"), records no peer, opens no administration connection, and
waits for no `erased`, since no peer ever held the space. A member the
erasure reaches takes it as any replica does ([peers.md](peers.md), "At
replicas"): it drops the space's units and objects once the erasure is
valid and stable in its view, or once it has held it for
`gap_key_timeout`, and meanwhile passes it on to the members it meets. A
member it never reaches keeps the space.

### 3.8 What is refused

A client refuses with `Unhosted`, at once, before it signs, sends or keeps
anything, and without waiting on any peer, each of these in an unhosted
space:

| What | Document |
|---|---|
| Admitting by a code exchanged through a peer's exchange mailbox, or several spaces at once through a peer | [admission.md](admission.md), "Exchange mailboxes" |
| Making, revoking or claiming an invite link | [ext-invite-links.md](ext-invite-links.md) |
| Attaching the space to a library | [ext-libraries.md](ext-libraries.md) |
| Keeping a home peer for the space | [ext-libraries.md](ext-libraries.md), 3.10 The home peer |
| Putting an object whose unit is to reach the stream only once a peer holds the object, where a client offers such a put | [units.md](units.md), 3.4 What a writer does, item 7 |
| A reference to an object of another space, where either space is unhosted | [adapter-blobs.md](adapter-blobs.md), "References" |
| A restricted space or carve-out | section 3.1 |
| An administrator's leave with no holder connected | section 3.6 |

A newcomer that joins through a peer is never refused by this document:
it cannot know the space before it is welcomed, and its approver refused
first.

### 3.9 Space files

A space file of an unhosted space ([ext-space-files.md](ext-space-files.md))
is made as any space's: it holds the space sealed, and moves from device to
device by the application's own route. A device that imports one reads the
mark from the genesis the file carries before it presents anything, and
applies section 3.2 from then on. What a client that lacks this document
does with such a file is section 4's.

## 4. Security considerations

- **What a peer learns.** From a client that applies section 3.2,
  nothing of an unhosted space: not its ID, not that it exists, and not
  its link to the spaces presented beside it. The device's member
  endpoint still registers with relays, which see endpoints connect, as
  for any member connection ([transport.md](transport.md), "The iroh
  binding").
- **Members are not bound.** The mark is a rule for conforming clients,
  not a boundary against a member. A member's device holds the space's
  keys and events, and nothing stops a hostile one from uploading them to
  a peer, which stores them sealed as it stores any space. What a member
  reads, it keeps.
- **Clients that lack the rule.** A client that applies none of
  section 3.2, such as one that reads descriptor key 5 as a later
  document's and nothing more, is never admitted, since the grant that
  admits it is held. A welcome from a conforming signer carries key 10,
  which such a client, reading welcome keys 1 to 9 only, refuses before
  it follows the space. What stays uncovered: such a client that follows
  the space by another way presents it. One that imports a space file of
  the space, or takes a welcome from a signer that left key 10 out, holds
  the space and presents the state it holds to its peers; one that
  follows a space by a welcome handed over a member connection presents
  the state the wrap holds while it checks the welcome
  ([admission.md](admission.md), "Welcomes"), and one that keeps the
  space after the check fails presents it to every peer it connects to,
  may spend on it a ticket it holds for creating spaces, and may store at
  a peer the events of it that it holds, sealed, as it serves a peer what
  the peer lacks of any space. The peer then learns the space ID and
  holds sealed events of the space. Only clients that apply section 3.2 keep the
  space off every peer, so an application gives the mark its full meaning
  by admitting only devices that do.
- **A person's new device that reads welcome keys 1 to 9 only**, admitted
  on a direct connection, takes every hosted space of the person first,
  since the welcomes of unhosted spaces come last
  ([admission.md](admission.md), "A person's new device"). It refuses the
  first welcome with key 10 as `Malformed`, and its join ends there with
  `Malformed`, after it adopted the person's list and took the hosted
  spaces: it is on the person's list and holds those spaces, but follows
  none of the unhosted ones, and never dials the approver's member
  ticket, as a join that completes does. It closes the connection, which
  ends the approver's hand-over of the rest; the `add` stands.
- **A person's new device that lacks this document** but reads welcome
  key 10, as admission.md asks of every client, admitted on a direct
  connection, also takes every hosted space of the person first. At the
  first unhosted one, the welcome's key 10 agrees with the genesis, and
  the delivery is held `ExtensionRequired`, since it follows the genesis
  (the table at the head of this document): its check
  of that welcome fails ([admission.md](admission.md), 3.4 A person's
  new device, step 3), and its join ends there with `ExtensionRequired`,
  as any admission into a space that needs a document it lacks does. It
  is on the person's list and holds the hosted spaces; it holds that
  unhosted space as a later document's, admitted to nothing, signs
  nothing in it and presents nothing of it to a peer (section 3.2); it
  follows none of the unhosted spaces after it, and never dials the
  approver's member ticket. The `add` stands.
- **Senders that break this document.** A client that deposits a welcome
  to an unhosted space at a peer, or admits to one through a peer, or
  hands one over a member connection naming peers, and leaves key 10 out,
  leads the newcomer to fetch the space from those peers, which then learn
  its ID before the newcomer can read the mark and refuse the welcome
  (section 3.2, "Before the genesis").
- **A removed device.** Only a member tells a removed device of its
  removal (section 3.6). One that no member holding the removal meets
  again keeps the space, shows it as its own, and writes changes no member
  takes, until it meets one.
- **Loss.** An event is durable once one other member holds it, and that
  member's storage is a device that may be lost too. With no peer, a
  space survives only on its members' devices.
- **Reaching each other.** Members with no peer lose each other when both
  have rotated their member endpoint keys ([rationale.md](rationale.md),
  "Known limits"). A device that uses a peer for its other spaces learns
  relays from that peer, and its member endpoint registers with them as
  with any relay.
- **The leaving window.** A leaving administrator keeps its attaches for
  up to 30 seconds after its removal so that a holder can hold it. What it
  sends then it could have sent before its removal; the member detaches it
  once it has stored and acknowledged the removal, and seals nothing more
  for it.

## 5. Test vectors

[ext-unhosted-spaces.json](vectors/ext-unhosted-spaces.json). An
implementation of this document MUST read every descriptor as the file
says, refuse each refused one with its class, and hold each held one; an
implementation that lacks it MUST hold each descriptor of the `lacking`
family's space.

- `descriptors`: an unhosted space's descriptor, and one with an
  application kind, read with `unhosted`; refused ones with their class
  (key 5 of 0, of 2, and as text); and later documents' ones, held: key 5
  with key 2, and key 5 with key 6.
- `lacking`: a genesis whose descriptor carries key 5, with a grant and an
  anchor after it, as an implementation that lacks this document judges
  it: the genesis valid, the rest `ExtensionRequired`, and the mark still
  recognised (`mark`), as roster.md asks of every client.
- `grant`: an edge of the grant graph to an unhosted space, which never
  counts (`GrantOfReserved`) at every implementation.
- `welcome_key`: admission.md's welcome key 10: a welcome to an unhosted
  space, which a client that reads keys 1 to 9 only refuses (`Malformed`),
  and one to a hosted space, which it reads; key 10 of 0, of 2 and as
  text, refused; and key 10 against the genesis's mark, the welcome taken
  when they agree and refused (`MarkMismatch`) when they do not. Every
  client reads this family as the file says.
