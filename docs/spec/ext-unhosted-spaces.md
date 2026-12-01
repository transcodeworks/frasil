# Unhosted spaces
Protocol 1. Vectors: [ext-unhosted-spaces.json](vectors/ext-unhosted-spaces.json).

This extension specifies the **unhosted space**: a space that no always-on
peer hosts. Its members' devices sync it among themselves over member
connections, and no device that implements this document presents it to a
peer or stores anything of it there. Descriptor key 5 marks a space
unhosted, from its genesis and for good.

It extends [roster.md](roster.md) (descriptor key 5),
[transport.md](transport.md) (what a device presents to a peer, deposits in
a peer's mailbox and does on its own removal), [units.md](units.md)
(durability), [at-rest.md](at-rest.md) (retention),
[admission.md](admission.md) (the routes of admission and the welcome),
[peers.md](peers.md) (erasure and credentials requests) and
[identity.md](identity.md) (recovery entries), and, where an
implementation has them, [ext-guests.md](ext-guests.md) (leave requests and
`online_freshness`), [ext-invite-links.md](ext-invite-links.md),
[ext-libraries.md](ext-libraries.md),
[ext-restricted-spaces.md](ext-restricted-spaces.md),
[ext-ephemeral.md](ext-ephemeral.md),
[ext-deposit-tokens.md](ext-deposit-tokens.md) and
[adapter-blobs.md](adapter-blobs.md) (references). It uses
[overview.md](overview.md)'s conventions. A peer implements nothing of it:
the descriptor travels sealed, and no device that implements it shows the
space to a peer.

**A core implementation that lacks this extension:**

| What this document defines | A core implementation |
|---|---|
| Descriptor key 5 | reads the descriptor as a later document's ([roster.md](roster.md), "The space descriptor"): holds every event of the space after the genesis as `ExtensionRequired`, signs nothing in it, and tells the application that the space needs a version it lacks. The grant that would admit it is held, and accepting a grant needs it valid ([admission.md](admission.md), "Accepting a grant"), so it is never admitted |
| A grant of an unhosted space | never counts (`GrantOfReserved`), as at every implementation |
| The client's rule (section 3.2) | does not apply it; section 4, "Devices that lack this document", says what follows |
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
  descriptor is sealed. The rule is therefore the clients': no device that
  implements this document presents the space to a peer, stores anything
  of it there, deposits anything of it in a peer's mailbox, or names a
  peer in a welcome to it. Each device applies the rule from its own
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
  space or a carve-out, has neither under it, and never becomes hosted.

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

Nothing turns a hosted space into an unhosted one, or the reverse: an
application that wants a space's content elsewhere copies it into a new
space.

### 3.2 The client's rule

A device **knows** that a space is unhosted once it holds the space's
genesis and has read key 5 in its descriptor; it keeps the genesis at rest
with the log, so it knows again after every restart. A device that knows
it, on every connection to a peer, whatever the connection was opened for:

1. MUST NOT present a credential of the space ([transport.md](transport.md),
   "Presenting credentials": the read credential, the upload key, an
   administrator pseudonym or a fetch key), so a peer never learns the
   space ID from it, nor links the space to the others presented on the
   connection;
2. MUST NOT store an event, object or chunk of the space at a peer, send a
   `LibraryAttach` for it ([ext-libraries.md](ext-libraries.md)), spend on
   it a ticket it holds for creating spaces, or register a recovery entry
   for it ([identity.md](identity.md), "Fetch keys and recovery entries");
3. MUST NOT deposit in a peer's mailbox an item of the space: a welcome to
   it (section 3.3), a leave request ([ext-guests.md](ext-guests.md)), a
   welcome request or an access request ([admission.md](admission.md)),
   or an invite link's drop ([ext-invite-links.md](ext-invite-links.md));
4. MUST NOT relay an ephemeral frame of the space through a peer
   ([ext-ephemeral.md](ext-ephemeral.md)), or draw a deposit token as one
   of its writers ([ext-deposit-tokens.md](ext-deposit-tokens.md)).

**Before the genesis.** A device that follows a space by a welcome handed
over a member connection presents nothing of that space to a peer until
it holds the space's genesis: the space's events come from the approver on
that connection ([admission.md](admission.md), "Welcomes"), and the device
cannot yet know whether the space is unhosted. A welcome to an unhosted
space reaches a peer's mailbox only from a device that breaks section 3.3;
a device that follows the space from there fetches it as admission.md
says, and applies this rule from the moment it knows.

The space syncs on member connections as any space does
([transport.md](transport.md), "The member handshake", and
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

**Welcomes.** A welcome to an unhosted space names no peer: key 8 is the
empty array. Its signer keeps it as a waiting welcome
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

**An administrator** leaves by its own removal, as in any space. In an
unhosted space only a member can hold that removal, so transport.md's
re-check changes for it:

- the leaving device MUST NOT sign its removal unless a member connection
  holds an admitted attach of the space with another member's device; it
  refuses with `Unhosted` otherwise, signs nothing, and keeps the space;
- once it has signed, it keeps each attach of the space, instead of
  detaching at once, while the removal is not durable and for at most 30
  seconds after it learned of it, so that the removal reaches the member
  there as any event does;
- a member that stores a removal of the device at the other end of an
  attach acknowledges it on that attach before it detaches that device;
  the leaving device takes that `Ack` from the attach's sync stream even
  when it reads the member's `Detach`, on the control stream, first;
- the leaving device forgets the space once a member's acknowledgement
  makes the removal durable (section 3.4). If none comes within the 30
  seconds, it reports the failure and keeps the space: the removal stays
  in its outbox, and a later leave finishes once a member holds it.

**A member that does not administer** leaves by a leave request
([ext-guests.md](ext-guests.md), "A leave request"), which reaches an
administering device only as an ephemeral message on a member connection:
nothing is deposited. If no administering device of the space is
connected, or the implementation lacks ext-ephemeral.md, the client
reports `Unhosted`, sends nothing and records no request, so the member
writes on, or forgets the space ([at-rest.md](at-rest.md), "Forgetting a
log, and re-keying") as it wishes. A request sent reaches only the
administering devices connected at that moment; no one carries it later.

### 3.7 Erasure

An erasure ([peers.md](peers.md), "Erasure") executes at peers, and an
unhosted space has none. A device that erases an unhosted space signs the
erasure as in any space, and drops the space at once, as a replica drops a
space it holds an erasure of ([peers.md](peers.md), "At replicas"). It
keeps no residue ("A device's own erasure"), records no peer, and waits
for no `erased`, since no peer ever held the space, nor for a member. The
erasure travels to members as any event does while the space is still
held; a member it reaches, directly or through another member, drops the
space as any replica does, and one it never reaches keeps the space.

### 3.8 What is refused

A client refuses with `Unhosted`, at once, before it signs, sends or keeps
anything, and without waiting on any peer, each of these in an unhosted
space:

| What | Document |
|---|---|
| Admitting by a code exchanged through a peer's exchange mailbox, or several spaces at once through a peer | [admission.md](admission.md), "Exchange mailboxes" |
| Admitting through a lookup of an account | [admission.md](admission.md), "Lookups" |
| Making, revoking or claiming an invite link | [ext-invite-links.md](ext-invite-links.md) |
| Attaching the space to a library | [ext-libraries.md](ext-libraries.md) |
| Keeping a home peer for the space | [ext-libraries.md](ext-libraries.md), 3.10 The home peer |
| Putting an object whose unit is to reach the stream only once a peer holds the object, where a client offers such a put | [units.md](units.md), 3.4 What a writer does, item 7 |
| A reference to an object of another space, where either space is unhosted | [adapter-blobs.md](adapter-blobs.md), "References" |
| A policy that sets `online_freshness` | [ext-guests.md](ext-guests.md), "The writer's decision" |
| A restricted space or carve-out | section 3.1 |
| An administrator's leave with no member connected; a leave request with no administering device connected | section 3.6 |

A newcomer that joins through a peer is never refused by this document:
it cannot know the space before it is welcomed, and its approver refused
first.

## 4. Security considerations

- **What a peer learns.** From a device that implements this document,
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
- **Devices that lack this document.** Such a device is never admitted,
  since the grant that admits it is held. Core does not forbid it to
  present a space it follows, though: a device that follows a space by a
  welcome handed over a member connection keeps the state the wrap holds
  while it checks the welcome ([admission.md](admission.md), "Welcomes"),
  and may present that state to its peers in that time. An implementation
  that keeps the space after the check fails presents it to every peer it
  connects to, and may spend a ticket it holds for creating spaces on it,
  and store its genesis at a peer that hosts new spaces: the peer then
  learns the space ID and holds one sealed event. Only devices that
  implement this document keep the space off every peer, so an
  application gives the mark its full meaning by admitting only devices
  that run such a build.
- **Loss.** An event is durable once one other member holds it, and that
  member's storage is a device that may be lost too. With no peer, a
  space survives only on its members' devices.
- **Reaching each other.** Members with no peer lose each other when both
  have rotated their member endpoint keys ([rationale.md](rationale.md),
  "Known limits"). A device that uses a peer for its other spaces learns
  relays from that peer, and its member endpoint registers with them as
  with any relay.
- **The leaving window.** A leaving administrator keeps its attaches for
  up to 30 seconds after its removal so that a member can hold it. What it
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
  it: the genesis valid, the rest `ExtensionRequired`.
- `grant`: an edge of the grant graph to an unhosted space, which never
  counts (`GrantOfReserved`) at every implementation.
