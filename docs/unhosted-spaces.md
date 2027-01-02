# Spaces with no peer

Frasil works with an always-on peer, and works without one. A space is
**unhosted** when no peer ever holds it: its members' devices sync it among
themselves over member connections, and no device ever shows it to a peer,
even a device that uses a peer for its other spaces. Uses include:

- two people collaborating in one session, side by side or across the
  internet through a relay;
- one person's own devices keeping something in step;
- devices on a network with no internet access;
- an application that names an iroh relay and runs no peer at all;
- a space of large files, such as renders or recordings, that must never
  reach a server although the same device syncs its other spaces through a
  peer.

The specification is [ext-unhosted-spaces.md](spec/ext-unhosted-spaces.md).
The API is behind the `ext-unhosted-spaces` feature of `frasil`, which
`p1-full` includes, and is built into the browser package and the native
bindings.

## Creating one

```rust
let space = device.create_unhosted_space().await?;
assert!(space.is_unhosted().await);
let note = space.create_document()?;
note.edit(|doc| doc.get_text("body").insert(0, "draft")).await?;
```

`Device::create_unhosted_space_of_kind` names the space's kind as
`Device::create_space_of_kind` does. In the browser package the calls are
`device.createUnhostedSpace()`, `device.createUnhostedSpaceOfKind(kind)` and
`space.isUnhosted()`; in Swift and Kotlin, `createUnhostedSpace()`,
`createUnhostedSpaceOfKind(kind)` and `isUnhosted()`.

The mark is in the space's first event. It never changes, every member's
device reads it from the space itself, and each one keeps the space off
every peer: at connect, at each upkeep pass, after a restart, on a
connection opened only to use a peer's mailbox, on the connections that
store administrator changes, and before and after it joins. A device that
joins over a member connection shows the space to no peer until it has
read the mark, and a welcome to an unhosted space says so itself. The
application repeats nothing. A space cannot be turned into a hosted one, or
the reverse; to move its content, copy it into a new space.

## How members reach each other

Members' devices meet the way any members do without a peer:

- on the local network, with `Options::local_discovery` or
  `Device::discover_locally`;
- at the addresses they kept from earlier connections, which a device
  dials again when it opens, and, while it stays open, whenever a member
  connection drops and until the member answers: after a random wait
  under a bound that starts at 10 seconds and doubles to 5 minutes, back
  to 10 seconds once a connection with that member has held for a
  minute. The application calls nothing for this;
  `Space::connected_members` says who is connected now;
- through iroh relays: those the application names with `Options::relay`,
  or, when it names none, those the first peer the device connects to for
  its other spaces names. A relay forwards packets between two devices and
  stores nothing, so the space reaches no server through it.

Changes move only while two members are connected. Two members with no
shared network and no relay meet again only at the addresses they kept,
until both have rotated their member endpoint keys
([`ext-next-endpoints`](spec/ext-next-endpoints.md) stretches that to two
rotations each).

## Admitting members

These routes need no peer, and work in an unhosted space:

- a nearby code: `Space::invite` on the administrator, `Device::join` on
  the newcomer;
- a person's new device over a direct connection: `Device::invite_device`
  and `Device::join_person`;
- a grant with no code, whose welcome goes over a member connection:
  `Space::admit_member`, `Space::admit_member_administrator` and
  `Space::grant_person`. The welcome waits on the granting device until the
  two devices next connect; nothing is deposited at a peer.

A person's new device admitted through a peer (`Device::admit_device` or `Device::admit_device_at` on
the approver, `Device::join_person_via_peer` on the new device) receives the person's hosted spaces through that peer at
once, and each unhosted one over a member connection, the next time it
connects to the approving device.

## What is refused

A call that needs a peer returns `Error::Unhosted` at once, before it signs,
sends or keeps anything, and without waiting on a peer:

| Call | Why |
|---|---|
| `Space::admit`, `admit_with`, `admit_administrator`, `admit_at`, `admit_administrator_at` | the code exchange goes through a peer's mailbox |
| `Device::admit_spaces_via_peer` with an unhosted space among them | likewise, for the whole batch |
| `Space::invite_link`, `invite_link_with`, `invite_link_for`, `revoke_invite_link` | the link's drop is kept at peers |
| `Device::join` with an invite link of an unhosted space, which only a device that breaks the specification makes | a claim hands the claimant's list to peers; the device refuses once it reads the mark, before it signs, and forgets the space |
| `Space::attach_library` | a library bills a space a peer hosts |
| `Space::set_home_peer` | no peer is ever its home |
| a put with `PutVersion::published`, `Blobs::put_from_published` | it waits for a peer to hold the bytes |
| `Blobs::reference_from` from or into an unhosted space | a reference rests on a hold at peers |
| `Space::create_restricted`, `Document::carve_out` | restricted spaces and carve-outs of an unhosted space are not made |
| `Space::leave` by an administrator with no other member connected (another device of its own person does not count when the leave removes the person) | only a member can hold its removal |
| `Space::admit_member`, `admit_member_administrator`, `grant_person` in a build without member connections, such as a browser's | no welcome can reach the newcomer |

`Error::what_to_do` says what to do instead. In the browser package the
error code is `unhosted`; in Swift the error is `FrasilError.unhosted`, and
in Kotlin `FrasilException.Unhosted`, each with the reason.

Other things that only a peer does are simply not done: no recovery entry
is registered for the space, no library ticket the device holds is spent on
it, and no deposit token is drawn for it. `Space::pause_sync` is unchanged:
it pauses sync with peers, which an unhosted space never has.

## Durability, blobs, leaving and erasure

- **Durable.** A change is durable once another member's device has
  acknowledged it: any member, at any level, another device of the same
  person included. `Space::is_durable`, `Space::flush` and
  `Space::wait_durable` count that, and `flush`'s failure says that no
  other member holds the changes yet. A member that took the space's events
  over the connection that admitted it acknowledges them as soon as the two
  meet.
- **Blobs this device put** stay on it until the application drops them
  with `Blobs::drop_local`, which it may at any time: no peer will ever hold
  them, and another member holding a copy does not release this one. They
  count outside the blob cache's budget. A member's copy is not a backup the
  device relies on; drop a blob only once the application knows where its
  bytes are.
- **Leaving.** An administrator's `Space::leave` needs another member's
  device connected, one that stays a member after the leave: another
  device of the same person does not count when the leave removes the
  person. With none it returns `Error::Unhosted` and signs nothing.
  Otherwise it signs its removal, and from that moment the device is no
  member: the space is read-only on it. It waits up to 30 seconds for that
  member to hold the removal, and then forgets the space; if none does in
  time, it returns an error and keeps the space, still read-only, and
  calling `Space::leave` again finishes once a member holds the removal,
  after a restart too: from then on each connection to a member hands it
  the removal, before or after the call.
  A member that does not administer needs no administrator connected. It
  seals its leave requests to each administering device whose keys it
  holds, keeps them at rest with the record that it left, and hands them
  over each member connection with one of those devices, the one open
  now and each that opens later, after a restart of either side too, for
  up to 30 days; with the `ephemeral` feature it also sends them on the
  ephemeral channel to those connected now. Nothing is deposited. An
  administrator that acts on a request sends back a signed
  acknowledgement over a member connection, and the member reports
  `Event::LeaveActedOn`, then `Event::Removed` once the removal reaches
  it. The call fails, with nothing signed or recorded, when the device
  holds no administering device's keys to seal to, and, when no
  administering device is connected to take the request as an ephemeral
  message, for a guest that keeps nothing at rest and for a device built
  without the `iroh` feature, which opens no member connection to hand it
  over later. From then on
  the device writes nothing in the space; if no administrator removes
  it, forget the space.
- **Erasure.** `Space::erase` signs the erasure, hands it to the members
  connected at that moment, waiting up to 5 seconds for one to acknowledge
  it, and then drops the space, keeping nothing of it: no peer ever held
  it, so none is asked. A member the erasure reaches drops the space's
  content as it does for any erasure, once the erasure is stable in its
  view or after the gap key timeout, and passes the erasure on; a member
  it never reaches keeps the space.

## Removing a member

A removed device learns of its removal only from another member, since no
peer holds the space. A member that removes a device, or receives its
removal, sends it the removal on their member connection before it
detaches it; a removed device that connects later to a member that holds
the removal is served it for a few seconds before it is detached. The
removed device then reports `Event::Removed`, as in any space. A removed
device that never meets a member again keeps the space as it was.

## Space files

With the `space-files` feature, an unhosted space exports as any space
does, and the file carries it sealed by whatever route the application
chooses. A device that imports the file reads the mark from it and shows
the space to no peer.

## In the browser

A browser has no member connections. An unhosted space created there stays
on that device: it is written and read there, kept at rest, and never
presented to a peer the device uses for other spaces. No other device joins
it from the browser, `admitMember` and `grantPerson` reject with `unhosted`,
and so does every call that needs a peer. Use it for data that must stay in
that browser.

## Builds without this feature

Every build of this crate recognises the mark and keeps such a space off
every peer, with or without `ext-unhosted-spaces`: the feature adds only
creating unhosted spaces and taking part in them. A build without it reads
the space as a later version's: it holds the space, signs nothing in it,
reports `Event::NeedsLaterVersion`, and is never admitted.

A build without the feature that joins a person over a direct connection
(`Device::join_person`), from a device that has it, takes the person's
hosted spaces first, since the unhosted ones come last. At the first
unhosted space `join_person` returns `Error::Class("ExtensionRequired")`.
By then the device is on the person's list and holds every hosted space at
its grant's level; it holds that unhosted space as a later version's,
admitted to nothing and shown to no peer, takes none of the unhosted spaces
after it, and has not connected to the approving device as a join that
completes does. The approving device's `DeviceInvitation::admitted`
succeeds.

A client that lacks the mark entirely, reading welcome keys 1 to 9 only,
reads welcomes that carry it as malformed, and so never follows an
unhosted space from a welcome; a person admitting a new device on a direct
connection hands over the unhosted spaces last, so such a device takes
every other space first, then fails its join at the first unhosted one: it
is on the person's list and holds the hosted spaces, but none of the
unhosted ones. Such a client
can still learn an unhosted space another way: from a space file of it, or
from a welcome whose sender left the mark out. It then shows the space's
ID to its own peers, may spend a ticket it holds for creating spaces on it,
and may store the events it holds at a peer, sealed. Admit to an unhosted
space only devices that run a build that recognises the mark.

## Limits

- An unhosted space is never a member of another space: a grant of it
  never counts. It may grant other spaces itself.
- Restricted spaces and carve-outs of an unhosted space are not made by
  this crate, `frasil::advanced` included. A client that does not follow
  the specification could make one; it would be an ordinary hosted space.
- A member's device is not bound by the mark the way a server is bound by
  code it does not run: a hostile member can upload what it holds to a
  peer, which stores it sealed. The mark keeps conforming devices honest; it
  does not make a member trustworthy.
- With no peer, the space lives only on its members' devices. Losing every
  device that holds a change loses the change.
