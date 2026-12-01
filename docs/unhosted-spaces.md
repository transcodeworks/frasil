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
connection opened only to use a peer's mailbox, and before and after it
joins. The application repeats nothing. A space cannot be turned into a
hosted one, or the reverse; to move its content, copy it into a new space.

## How members reach each other

Members' devices meet the way any members do without a peer:

- on the local network, with `Options::local_discovery` or
  `Device::discover_locally`;
- at the addresses they kept from earlier connections, which a device
  dials again when it opens;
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

## What is refused

A call that needs a peer returns `Error::Unhosted` at once, before it signs,
sends or keeps anything, and without waiting on a peer:

| Call | Why |
|---|---|
| `Space::admit`, `admit_with`, `admit_administrator` | the code exchange goes through a peer's mailbox |
| `Device::admit_spaces_via_peer` with an unhosted space among them | likewise, for the whole batch |
| `Space::invite_link`, `invite_link_with`, `invite_link_for`, `revoke_invite_link` | the link's drop is kept at peers |
| `Device::join` with an invite link of an unhosted space, which only a device that breaks the specification makes | a claim hands the claimant's list to peers; the device refuses once it reads the mark, before it signs, and forgets the space |
| `Space::attach_library` | a library bills a space a peer hosts |
| `Space::set_home_peer` | no peer is ever its home |
| a put with `PutVersion::published`, `Blobs::put_from_published` | it waits for a peer to hold the bytes |
| `Blobs::reference_from` from or into an unhosted space | a reference rests on a hold at peers |
| `Space::create_restricted`, `Document::carve_out` | restricted spaces and carve-outs of an unhosted space are not made |
| `Space::leave` by an administrator with no other member connected | only a member can hold its removal |
| `Space::leave` by a member that does not administer, with no administrator connected | its request reaches only an administrator connected now |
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
  device connected: it signs its removal, waits up to 30 seconds for a
  member to hold it, and then forgets the space. With none connected it
  returns `Error::Unhosted` and signs nothing; if no member acknowledges in
  time it returns an error and keeps the space, and a later call finishes.
  A member that does not administer (with the `ext-guests` and `ephemeral`
  features) sends its leave request to the administrators connected at that
  moment; with none connected the call returns `Error::Unhosted`, nothing
  is recorded, and the member can still write, or forget the space with
  `Space::forget`.
- **Erasure.** `Space::erase` signs the erasure and drops the space at
  once, keeping nothing of it: no peer ever held it, so none is asked. The
  erasure reaches the members it can as any change does; a member it never
  reaches keeps the space.

## In the browser

A browser has no member connections. An unhosted space created there stays
on that device: it is written and read there, kept at rest, and never
presented to a peer the device uses for other spaces. No other device joins
it from the browser, `admitMember` and `grantPerson` reject with `unhosted`,
and so does every call that needs a peer. Use it for data that must stay in
that browser.

## Devices without this feature

A build without `ext-unhosted-spaces`, the released 0.1.0 among them, reads
the mark as a later version's: it holds the space, signs nothing in it,
reports `Event::NeedsLaterVersion`, and is never admitted. It does not
apply the rule above, though. Such a build that is handed a welcome over a
member connection keeps the space's state while it checks it, and may
present the space's ID to its own peers, spend a ticket it holds for
creating spaces on it, and store its first event at a peer that hosts new
spaces. The rest of the space stays sealed and stays off the peer. Admit
to an unhosted space only devices that run a build with the feature.

## Limits

- An unhosted space is never a member of another space: a grant of it
  never counts. It may grant other spaces itself.
- Restricted spaces and carve-outs of an unhosted space are not made.
- A member's device is not bound by the mark the way a server is bound by
  code it does not run: a hostile member can upload what it holds to a
  peer, which stores it sealed. The mark keeps conforming devices honest; it
  does not make a member trustworthy.
- With no peer, the space lives only on its members' devices. Losing every
  device that holds a change loses the change.
