# How Frasil works

This page shows Frasil's main flows as diagrams. The
[specification](spec/README.md) is the reference: each section names the
document that defines its flow, and this page leaves out what those
documents cover in detail.

## Who holds what

A device holds its keys and a replica of each of its spaces. A peer holds
the same data, sealed, and decides no event's validity. An account is
optional and only helps people find each other.

A device has three keys: an Ed25519 key and an ML-DSA-65 key, which sign
together, and an X-Wing key, to which keys are wrapped. Its name everywhere
is its **device ID**, a hash of all three (`Device::id`, a `MemberId`), so
no record can attach another key to a device: other keys give another ID.
A device takes anyone's keys from any source, and uses them only where they
hash to the ID or commitment it checks. Show and compare devices by their
ID, never by an Ed25519 key, which names nothing. See
[crypto.md](spec/crypto.md), "A device's keys".

```mermaid
flowchart TD
    subgraph trusted["Decides what is valid"]
        Device["Device<br/>keys, replica, roster"]
    end
    subgraph available["Adds availability, never trust"]
        Peer["Always-on peer<br/>sealed events and objects, mailboxes"]
        Relay["iroh relay<br/>forwards encrypted packets"]
    end
    subgraph findable["Adds discovery, never trust"]
        Account["Account server<br/>links a person to a subject"]
    end

    Device <--> Peer
    Device <--> Relay
    Device -. "optional lookup" .-> Account
```

See [overview.md](spec/overview.md), "Threat model".

## What a peer sees

| A peer sees | A peer never sees |
|---|---|
| Space IDs and stream IDs | Content, names and adapter types |
| Sizes and timing | Members, levels, capabilities and labels |
| Which devices write, and how often | Device lists |
| How often keys change | Who a wrapped key is for |
| Which objects units reference | Which device is reading |
| Administrators, under pseudonyms | Who holds a pseudonym, with the exceptions the overview lists |

See [overview.md](spec/overview.md), "What each party sees".

A writer can ask the peers to stop keeping a stream: `Space::release_stream`
(or `Document::release`, or `Space::release_documents` for every document of
a space, such as a restricted space whose documents the application drops for
good) signs a release that every peer and member receives. Peers then answer
`released` (410) for the stream, refuse its new units, stop counting its
bytes, and delete them after their `release_retention`. The device keeps what
it holds and writes nothing in the stream (`Error::Released`) until a writer
calls `Space::restore_stream` or `Document::restore`. See
[peers.md](spec/peers.md), "Release and restore".

A release is how an application deletes a document for good. Peers erase
nothing narrower than a whole space: `Space::erase`, for an administering
device, erases the whole space at its peers once its administrators have
acknowledged the erasure or the peer's erasure timeout has passed. When a
peer reclaims a released stream, it keeps the units that events outside the
stream name, as events without content, so that every member still places
what names them.

After dropping an erased space, the device keeps a keyless residue and asks
its saved peers again until each answers `erased`, or the application gives
it up. A peer that still holds the erasure late sends its cut, checkpoint
and slot standing. The device checks the signed evidence without content
keys and reports it immediately. If the slot is still listed, it requests
a welcome from the saved administrators, fetches a snapshot and judges the
checkpoint before erasing again or reporting the erasure void. If the slot
is absent, it reports that it can no longer erase the space at that peer.
See [checkpoint and erasure events](checkpoints.md).

## How an event is judged

Everything Frasil signs and syncs is an event. Each replica judges each
event from the events it holds, so replicas that hold the same events reach
the same state, in whatever order they received them. No check reads a
clock.

```mermaid
flowchart LR
    Event["An event arrives"] --> Open{"Can the replica open it?"}
    Open -->|"no"| Held["Held: kept, no verdict yet"]
    Open -->|"yes"| Complete{"Does it hold what the event depends on?"}
    Complete -->|"no"| Pending["Pending: kept, never applied"]
    Complete -->|"yes"| Rules{"Do the checks pass?"}
    Rules -->|"yes"| Valid
    Rules -->|"no"| Void
    Held -. "a key arrives" .-> Open
    Pending -. "the missing event arrives" .-> Complete
```

A unit the write rule rejects is refused and kept, because a later merge can
void the event that refused it. See [events.md](spec/events.md) and
[roster.md](spec/roster.md).

## Joining a space

Admission is one roster event. Here it rests on a six-digit code that both
people compare. The joiner commits to its side before the approver answers,
so a relay of the exchange gets one guess at the code. The messages travel
through a mailbox at a peer, over a nearby connection, or both.

```mermaid
sequenceDiagram
    actor Joiner
    actor Approver as Approver, an administrator

    Joiner->>Approver: Request, a commitment and a fresh key
    Approver->>Joiner: Response, sealed
    Joiner->>Approver: Reveal, sealed
    Note over Joiner,Approver: Both screens show one code,<br/>and both people compare it
    Approver->>Approver: Sign the grant into the roster
    Approver->>Joiner: Result
    Note over Joiner,Approver: The welcome carries<br/>the newcomer's key wrap
    Joiner->>Joiner: Fetch the space's history
```

A newcomer is admitted "with history" unless the administrator asks for
"from now on" (`Space::invite_with`, `Space::admit_with`,
`Space::invite_link_with`, `Guest::from_now_on`). With history, it
receives the earlier keys and builds each document from its units. From
now on, it reads only what is written after its admission and starts from
a history-free snapshot of the space taken at the admission; a member's
edit made concurrently with the admission can rest on what that snapshot
leaves out, and so does an accept, written after the admission, of a
suggestion made before it, since the snapshot carries no suggestions. The
newcomer then holds that edit or accept without being able to apply
it: the document is behind its base (`Space::behind_their_base` lists
such documents), the
edit and every edit written over it wait (their history entries show
`Effect::Waiting("Pending")`), and the device's own edits go on as
before. It asks the next member at `write` or above it syncs with, once
that member holds everything it holds, for a fresh history-free state of
the document, and takes it only when it holds a waiting edit and loses
nothing the document showed; it keeps it and takes it again each time it
opens. A member whose answer it refused is not asked again until the
device opens again. Meanwhile it compacts and moves no such document,
makes no snapshot for another newcomer, answers no other member's request
for one, and admits no one "from now on" (such a grant fails with
`Error::NotAllowed`). That lasts until it syncs with a member that is not
behind: a device that syncs only with always-on peers stays behind until
it meets one. The
newcomer keeps the snapshot it started from and reads from it again each
time it opens. A device that no longer finds it, while it holds nothing
else of what the snapshot carried, reads none of the documents that hold
edits it cannot apply: `Document::text`, `Document::read`,
`Document::live` and edits fail with the class `Missing`, never an empty
or partial document. A document begun before its admission and not written
since is not held there at all, and reads as empty, as a new one does:
`Space::snapshot_missing` tells the application that the space is in this
state. The device then compacts nothing, moves and carves out no document,
answers no other member's request for a snapshot, and admits no one "from
now on". If the snapshot was published, the device finds it when it
arrives. Ask for "from now on" only for a newcomer that must not read the
past. See [roster.md](spec/roster.md), 2.3 Changes, "History".

A space carved out of a larger one (`Document::carve_out`) is the
exception: there `Space::invite`, `Space::admit` and `Space::invite_link`
admit "from now on", and with history only when the `_with` call asks for
it (`Space::default_history` says which applies). A device outside the
larger space learns that space's membership, by which it checks a writer
who reaches the carve-out through it, only from the snapshot of an
admission from now on; admitted with history, it would hold that writer's
edits.

Through a peer's mailbox, the joiner's code names the peer as the joiner
reaches it, which may be an address only the joiner can use, such as a
page's own origin that forwards to the peer. An approver that reaches the
same peer at another address reads the exchange there and takes the code
as it is: `Space::admit_at`, `Space::admit_administrator_at`, and
`Device::admit_device_at` for a person's new device. It still takes the
Request only when its commitment is the code's.

A person's new device that joins through a peer
(`Device::join_person_via_peer`) is the person's once it has checked the
list it was added to and kept its keys sealed again. From then on
`JoiningPerson::finish` no longer fails. It waits up to a minute for the
spaces that grant the person, and its `Joined` lists those that arrived,
the IDs of those still on their way, and the first failure after that
point, such as welcomes that could not be collected. A space still on its
way goes on arriving by itself, and `Event::SpaceWelcomed` names it once
it has; welcomes left at the peer are collected again as the device
collects its mailbox there. `JoiningPerson::joined` gives only the spaces
that arrived.

Invite links and lookups through an account are the other ways in. A lookup
is shown as unverified until a code is compared. A device that is already a
direct member of another space can be admitted from that space's roster,
with no code ([below](#admitting-a-member-of-another-space)). See
[admission.md](spec/admission.md).

## Administrators and their ranks

Every administrator holds a rank, 0 to 255, and the space's creator holds
255. A larger rank outranks a smaller one: nobody changes or removes an
administrator of a higher rank, nor makes one above their own rank, and
when two administrators remove each other at once the higher rank stands,
between equal ranks the more senior. A device is made an administrator
only at a rank its caller names: `Space::raise`, `Space::admit_administrator`
or `Engine::grant_administrator`, and a batch grant takes one too. Nearby
admission carries no rank: it admits at most `write`, and a raise follows.
Name the ranks in the application, keep the top rank on few, well-guarded
devices, and set up a recovery member at the top rank. See
[Checkpoints](checkpoints.md#ranks) for what a lost or stolen top-rank
device does.

## Administrator access to many spaces

An application that already authenticated a device can grant it further
spaces by its device ID instead of comparing a new code for each space: the
ID commits to the device's keys, so each grant carries the same keys, and
what authenticates the device is how the application learned its ID. Keep
one space where that device is a direct member, and select it by its
previously authenticated `MemberId`, never by a display name. If the device
has no direct grant yet (including access through a person alone), admit it
to one target space with the ordinary code API first. Use that space as
`known_space` and batch the remaining targets; only that first admission
compares a code.

```rust,ignore
let reports = owner.admit_spaces_via_peer(
    peer_url, known_space, device_id, &project_spaces,
    |report| show_progress(report),
).await?;
let delivered: Vec<_> = reports.iter()
    .filter(|report| report.result.is_ok())
    .map(|report| report.space).collect();
let received = recipient.receive_spaces_via_peer(
    peer_url, owner_id, &delivered, |report| show_progress(report),
).await?;
```

This grants new members `Administer` with history; existing members are
promoted and retain their original history boundary. Each new grant
records `via` = `none`, since no code was compared for that space: a
device admitted to `known_space` by a compared code shows `code` there
and `none` in every space the batch grants it. A promoted member keeps
the `via` it was granted with in that space. The sender reads the device's keys
once, and checks its own authority separately in each target space. Each
roster grant is atomic. A report's `granted` says whether it committed;
`result` says whether the peer took the grant and sealed welcome. A failure
of delivery can follow a committed grant. Retry failed or unfinished spaces
after reconnecting, including ones whose grant committed: an existing member is promoted or receives another
key delivery. Other spaces continue after a failure.
Success at the sender does not mean the recipient has collected the welcome.

The receiver takes only expected spaces from the selected authenticated
approver, then checks each grant against its own keys and resolved roster.
It reports each space independently, and can collect again from the start
after a dropped connection. Missing welcomes time out after 60 seconds;
fetching a delivered space has its own 60-second deadline. A peer's mailbox
retention still applies: after expiry, the sender repeats the grant and
welcome. The application supplies the expected identities and space IDs
through its existing authenticated context. The API exchanges ordinary
roster grants and sealed device-mailbox welcomes, with no new wire format.

## Admitting a member of another space

An administrator can admit a device that another space it holds grants
directly, by the device's ID, with no code compared and no peer: the grant
carries the keys that the other space's roster names, which the ID commits
to. Only the device that holds those keys opens its welcome.

```rust,ignore
// `known` grants `device_id` directly; `space` is the one to admit it to.
space.admit_member(known.id(), device_id, Level::Write).await?;
space.admit_member_administrator(known.id(), device_id, rank).await?;
```

- The grant commits at once, offline, with history, and records `via` as
  `none`: no code was compared for it.
- The device's welcome goes over a member connection between this device
  and that one, such as the connection the two hold for the known space,
  and the device follows the space as it follows a person's grant. Only
  the device that signed the grant hands its welcome over; another member
  does not carry it. With a peer, the welcome also goes to the device's
  mailbox there.
- Whichever way a welcome arrives, the device keeps the space only once
  its own view of the space, fetched from the other side, agrees: the
  event the welcome names is valid, its author is the device that handed
  it over and administered the space there, it holds the device's key
  wrap, and the roster grants the device. A welcome is sealed, not
  signed, so any device that shares a space with this one could make one
  for a space that never granted it; the device forgets such a space,
  and one whose event has not arrived after 60 seconds with nothing more
  of the space arriving, or after 10 minutes whatever arrived, and keeps
  nothing of it, whether or not the connection is still open. A space
  whose grant takes longer than 10 minutes to arrive, such as a large
  space on a slow link, is therefore not joined by a welcome: join it by
  another route. A restart or a close during the check forgets the space
  too, as the device next opens. Call `Device::close` before opening the
  same store again in one process: a device that is only dropped goes on
  running its checks. Until the checks pass, the space is not listed,
  cannot be opened, is not signed in, and goes over the connection the
  welcome came over only; one collected from a peer's mailbox is fetched
  from peers. The other spaces its snapshot carries, along the grant
  path, are held the same way, kept with it when its checks pass, and
  forgotten otherwise, even when the space itself stays because it grants
  the device anyway. A caller
  that drops `receive_welcomes_via_peer` before it returns forgets every
  space that call was checking; a welcome whose check timed out is
  collected again on a fresh connection to the peer, after a restart,
  when the sender deposits it again, or by another call. A
  space the
  application joins by another route meanwhile, such as a compared code
  or an invite link, is that route's, and the check no longer decides
  it. The device checks at most 8 welcomes of one connection at a time;
  up to 4,096 more, and 16 MiB of them, wait their turn, as many as the
  connection has attach numbers left for (512 a side), and beyond that
  they are dropped, to come again on the next connection or from a peer.
- If the device is not connected, the welcome waits until it is. This
  device keeps it at rest, in the same commit as the grant, so it waits
  through restarts: the next member connection with the device hands it
  over, and each peer this device connects to receives it, even a peer it
  reaches only after a restart. A peer keeps a mailbox item only a while
  (72 hours by default while the device has never collected there), so
  this device deposits the welcome at each peer again 48 hours after
  the last deposit there, four times at each peer at most, so that a
  mailbox the device has collected there, which keeps every copy for up
  to 30 days, holds no more than four. A device that never collects at a
  peer finds the welcome there for about 9 days; after that the member
  connection, or a first deposit at another peer, still brings it. The
  welcome stops waiting once this device sees an event the device signed
  in the space after the grant (until then, each member connection hands
  it over again, which costs a device that holds the space nothing), once it is removed from the space (a device removed
  while away is neither handed nor sent the welcome at a peer), after 30
  days, the longest a peer keeps a mailbox item, and when it is the
  oldest of more than 4,096 waiting. A welcome is never made again: a
  device that has not taken the space up by then is removed and admitted
  again.
- It refuses a device that the known space reaches only through a person,
  a guest there, a device whose grant there has no effect or that forked
  there, a device the space has already, and, for a restricted space, a
  device its parent does not reach. It also refuses when the known space
  no longer reaches this device. A rank is at most the caller's own.
- A device that forgets the space while it is still in the roster keeps
  it forgotten: see "Forgetting a space" below.

What the grant proves is only that some administrator of the known space
granted that device ID. So an application that mirrors the known space's
device members into another space gives the known space's administrators
the power to admit to the other one. And a removal from the known space
does not reach the other space: the application mirrors removals itself,
with `Space::remove` in each space it mirrored the device into.

## Collaborating with no peer

Two people can work on a space together with no always-on peer, across
the internet, through an iroh relay that both devices name. The relay
forwards sealed QUIC packets and keeps nothing.

```mermaid
sequenceDiagram
    participant A as Host device
    participant R as iroh relay
    participant B as Guest device

    A->>A: Create the space and write, offline
    A-->>B: The invitation's text, by message or QR code
    B->>R: Dial the host's endpoint
    R->>A: Forward
    Note over A,B: Both screens show one code,<br/>and both people compare it
    A->>B: Grant, snapshot and member ticket, through the relay
    A<<->>B: Both edit, and the changes sync both ways
    A->>A: End the session: the guest is removed, keys rotate
```

- The application names its relays (`Options::relay`). Frasil names none,
  and a device with no relay reaches others only on its own network.
- On one local network, devices with `Options::local_discovery` need no
  relay either. Each announces the spaces it holds, four every 2 seconds
  in turn: with N spaces, a space is announced every ceil(N / 4) × 2
  seconds. A device that can read another's announcement dials it, and
  their connection then carries every space the two share.
- The host serves an invitation until a newcomer is admitted, another
  invitation replaces it, or the device closes; dropping the `Invitation`
  ends none of these. `Invitation::cancel`, or the handle
  `Invitation::canceller` gives to another task, withdraws it, and
  `admitted` fails with `Cancelled` at once. A newcomer that dials
  afterwards is not served by it, though every invitation of a device has
  the same text, so a later one serves it. One whose exchange has not
  reached the code is disconnected; one whose code is being compared is
  sent a Cancel, and its `join` fails with `Cancelled` while its person
  still compares. Nothing is signed. Once the host's person has confirmed
  the code, the admission goes ahead and cancelling has no effect.
- Either person can answer no while the other still compares. Each side
  reads the other's Cancel as it comes, and the other side's `confirm`
  future is dropped: the host's no ends the newcomer's `join` with
  `Cancelled`, the newcomer's no ends the host's `admitted` with
  `Mismatch`, at once, and the host signs nothing. A newcomer's no that
  reaches the host only after the host signed ends `admitted` with
  `Mismatch` too, once the host has removed the grant the newcomer never
  took; when the host's log cannot show that it took nothing, the grant
  stands and `admitted` fails with `AlreadyMember`. So it does when the
  pairing's 90-second deadline passes once the grant is signed; before
  that, the deadline ends `admitted` with `Timeout`, and nothing is
  signed.
- A newcomer whose grant stands but who took nothing of it is admitted
  again by the next invitation it pairs with, when that offers what the
  grant gave: the same level and history. Outside a carve-out, a device
  granted "from now on" that took nothing is refused with `AlreadyMember`
  by `Space::invite`, which offers "with history"; `Space::invite_with`
  with `HistoryMode::FromNowOn` admits it again.
- A guest reads what the space held before, its files included, which it
  fetches from the host. `Guest::from_now_on` admits one that reads only
  what is shared from its admission on, and the files put after it.
  Ending the session removes it either way. A guest that keeps nothing at
  rest (`Guest::nothing_at_rest`) is admitted from now on only on a nearby
  connection, as here; `Space::admit_guest`, through a peer's exchange
  mailbox, admits it with history only.
- Changes move only while both devices are connected:
  `Space::connected_members` says who is connected now. An always-on peer
  is what keeps changes for someone who is away.
- Devices reconnect at the member tickets they kept until both member
  endpoint keys have rotated, which happens daily and at each new network.
  After that, one of them sends a fresh invitation.
- A browser reaches other devices only through an always-on peer: the
  browser package has no iroh binding.
- Sharing one document of a larger space works the same way: carve the
  document out (`Document::carve_out`) and invite the guest into the space
  it moved to. That guest is admitted from now on whatever its terms say:
  it is no member of the larger space, and its snapshot is what carries
  that space's membership, by which it checks who writes the document. So
  a carve-out's guest that keeps nothing at rest is admitted only on a
  nearby connection.
- A space made with `Device::create_unhosted_space` never reaches a peer,
  even on a device that uses a peer for its other spaces: its members sync
  it only among themselves ([Spaces with no peer](unhosted-spaces.md)).

## Removing a member

A removal is strict for writes: replicas refuse the member's later units and
its concurrent ones. It is eventual for reads: it protects what writers seal
once they have heard of it.

```mermaid
sequenceDiagram
    actor Admin as Administrator
    participant Log as The space's log
    actor Writer as Other writers
    actor Removed as Removed member

    Admin->>Log: Sign the removal
    Writer->>Log: Rotate to fresh keys, wrapped to the remaining devices
    Removed--xLog: Its concurrent and later units are refused
    Note over Log,Removed: A writer that has not heard yet still seals for the removed member.<br/>What a writer seals after hearing, the removed member cannot read.
```

The removal rotates the space's keys, and the removed device never receives
the new key. So the removal also carries, among its wraps, one sealed to each
removed device that holds only that event's body key. The removed device
opens the removal with it, resolves a roster without itself, and reports it:
`Space::level` is `None`, `Space::members` no longer lists it, and
`Device::events` gives `Event::Removed` (`"removed"` in the browser package).
An application can then drop what it cached from the space, and
`Space::forget` deletes the device's copy.

An administering device leaves with `Space::leave`: it removes its person,
when its person is a member, then itself, and forgets the space once a peer
holds the removals. A self-removal does not rotate, since the leaver would
hold the new key; another writer heals. A device that does not administer
sends leave requests to the administering devices instead, one for its own
device member and one for its person, each that the roster holds, and
writes nothing more there. It seals each request to each administering
device whose keys it holds and keeps those items at rest with the record
that it left, in every space: it hands them over each member connection
with that device, at once and on each that opens later, so no
administering device need be connected when it leaves. In a hosted space
it also keeps each item as a deposit at every peer it knows for the
space, connected or not, and deposits it again until a peer takes it.
The items go when an administering device acknowledges the request, when
the leaver holds its removal, after 30 days, or when it forgets the
space. With no administering device's keys to seal to, `Space::leave`
fails and nothing changes. A device with no later way to send, one built
without member connections or a guest that keeps nothing at rest, leaves
only when it knows a peer of the space to keep the requests for or an
administering device is connected to take them as an ephemeral message;
otherwise `Space::leave` fails with nothing signed or recorded. A device that left may call `Space::leave`
again, which replaces its requests. An administering device acts on a request only
if the roster lets it remove the member: any administrator removes a
member below `administer`, and only one of a rank at least its own removes
an administrator. The first of those whose rank delay passes checks the
request again and removes the member. A request for a person removes
the person, which ends every device's path through the person; a device
of the person's that is also a device member, or is in through another
path, stays in. The person's other devices write on until that removal
reaches them, and then read it as any removal. A device raised to
`administer` while its request waits writes again, and leaves as an
administrator does.

The administering device that removes the member answers each request it
acted on with a signed acknowledgement, sealed to the leaver's device:
over the member connection the request came on, or the next one, and in
a hosted space as a deposit at the space's peers. It answers too when a
request reaches it for a member its roster holds removed, under grants its
roster shows granted that member, if the request's signing device could
have asked for that member: at most four times for one member in a run,
for the first 256 members it answers in the run. The leaver checks the signature, and that its roster holds the
signing device at `administer` or names it as the author of the
member's removal; it drops what it kept for the request. Once every
request is answered or ended by the removal, and the roster grants the
leaver's device and person through no grant the requests did not name,
its leave is acted on: it gives `Event::LeaveActedOn` (`"leaveActedOn"`
in the browser package), and `Space::leave_acted_on` asks the same. A
request no one answers keeps the leave from being acted on while the
member it named is still granted, past its 30 days too, and a new grant
ends a leave acted on. The acknowledgement may come
before the removal does, as when the leaver has no peer to fetch the
removal from; a leaver that holds its removal first gets
`Event::Removed` only, and no acknowledgement event after it.

A removed member keeps everything it already received. When a space loses a
device, each space that inherits the loss through a grant rotates in a
cascade. See [roster.md](spec/roster.md) and [keys.md](spec/keys.md).

## Forgetting a space

`Space::forget` drops the space from this device and leaves the roster as
it is: other members still count the device. While the roster still
grants the device, directly or through its person, the space goes on the
device's forgotten list, kept at rest, with the grants by which the
roster reached it. The welcome the device was admitted by does not bring
the space back, though the device that granted it may still hand it over,
and a copy may still sit in the device's mailbox at a peer, which it
collects from the start each time: a welcome the list knows is refused
without fetching anything, and one that names some other event, such as a
later key delivery, is fetched, checked, and dropped again if it rests on
the same grants, its event remembered so that the same copy costs nothing
next time. An administrator's new grant of the device or its person,
signed after the forget, brings the space back and takes it off the list.

```rust,ignore
space.forget().await?;
let forgotten = device.forgotten_spaces().await; // the oldest first
device.unblock_forgotten(space_id).await?; // the next welcome brings it back
```

After `Device::unblock_forgotten`, the next welcome of the space is
followed as any other: one still in the device's mailbox at a peer, which
the device's upkeep collects, or one the granting device still keeps,
which it hands over on their next member connection. The granting device
keeps its welcome until it sees an event this device signed in the space
after the grant, for at most 30 days, so a space forgotten before this
device wrote there comes back on the next connection with the granting
device; after that, only a copy at a peer, or a new grant, brings it
back. A grant signed while an older grant of the same device or person
stays in force does not bring a forgotten space back, since the older
grant still decides: the administrator removes the device and grants it
again. The list holds at
most 4,096 spaces and drops the one forgotten longest ago first; entries
that another device of the person's decline notices made, for spaces this
device had not held, are bounded apart at 256 and never push those out
(see [Welcome policy](welcome-policy.md)). A space
kept in memory only is on the list in memory only, until the device
closes. A space the device left with `Space::leave`, or was removed from,
goes on no list: the roster no longer grants it, so only a new grant
brings it back anyway.

## Checkpoints

Membership history grows with every change. A checkpoint fixes the
membership at one point of a space's log; once every administrator has
written after it, it takes effect, and members may forget what came before
it. Devices propose and vote for checkpoints by themselves, and forget
what came before one only when the application turns forgetting on,
whether or not the space has an always-on peer: members carry what a
checkpoint needs to each other. A few outcomes need a person: a checkpoint
waiting for an administrator who will not return, which a member that
outranks it, or a recovery member, unblocks by removing or demoting it;
membership changes that came too late and must be made again; an erasure
or a release made too late, which the device signs again and reports; and
a checkpoint the device keeps out of. See
[Checkpoints](checkpoints.md) for what an application shows, and
[roster.md](spec/roster.md), "Checkpoints". A device reads a space's checkpoint record as the record's chunks open, without holding the whole record. A device that already holds the checkpoint's past keeps only a digest of it: for a record near its 256 MiB cap (roughly 80,000 member devices), the read took about 5 seconds natively and 11 to 16 seconds in a browser on a recent laptop, in under 10 MB. A device that starts from the checkpoint keeps the record's members, about 320 MB for that record in the read alone, so a very large space still needs a device with that much memory to join it.

## How keys change

A space's keys form a graph of states. Each rotation draws fresh secrets. A
link seals an earlier key under a later one, so that a holder of the later
key reaches the history. A member granted from now on starts after a break,
with no link back. A member granted with history receives, from the
device that admits it, a wrap of each earlier state that no link from the
current state reaches and that the device holds: the state each break cut
off, and the states a merge was made from. They go in the event that
admits it as far as its size allows, and the rest in key events that
follow it.

```mermaid
flowchart RL
    S4["State 4, current<br/>after a break"] -.-|"no link for the newcomer"| S3["State 3"]
    S3 -->|"link"| S2["State 2"]
    S2 -->|"link"| S1["State 1"]
    W["Wrap, one per device"] --> S4
```

Where a link cannot hang, because a possible holder is not entitled to what
it reaches, entitled members receive the earlier key by wrap instead. See
[keys.md](spec/keys.md).

A key change can cross an admission: a writer that had not yet seen the
newcomer rotates, and wraps the new state for every device but the
newcomer's. Every replica reads from the key events which devices each
delivery reached. When an entitled device was reached by none, a writer
that holds the state delivers it after its rank delay, in one key event
that wraps it for every inside device of every entitled member, so that
no other writer delivers it again. A member admitted by a link with
history is entitled as if granted, and one admitted from now on gains
nothing from before its admission. Entitlement only decides what a writer
delivers; no event is judged by it. The writer reads whom to wrap for
from the space as it stands when it signs, so a member removed or lowered
meanwhile gains nothing.

Such a delivery costs one wrap of about 1.2 kB per entitled device for
each state. In a space of 50 members with three devices each, a newcomer
that ten unlinked key changes crossed is owed about 1.85 MB, in two key
events, and every later newcomer that lacks the same states costs as much
again.

## Coming back after losing a device

```mermaid
flowchart TD
    Lost["A device is lost"] --> Other{"Another device left?"}
    Other -->|"yes"| Code["Add a new device by comparing a code"]
    Other -->|"no"| Secret{"A passkey or the recovery sheet?"}
    Secret -->|"yes"| Fetch["Derive a fetch key, and fetch the personal space"]
    Fetch --> Add["Add a new device to the device list"]
    Secret -->|"no"| Fresh["Make a new person"]
    Fresh --> Replace["Each space's administrators replace the old person"]
```

A person who still has a device, a passkey or the recovery sheet then revokes
the lost device from the device list. Each device of the person reads that
list: `Device::devices` gives the person's devices, revoked ones included,
and `Device::recovery` how many sheets, passkeys and agents are on it and
not revoked, so an application can ask for a sheet while none exists.
`Event::DevicesChanged` tells when either changes, here or on another of
the person's devices. Both read the device's own person only.

Recovery entries live in the person's personal space, so a device must
know which space that is before it makes a sheet or adds a passkey. The
device that made the person knows, and so does one that recovered. A
device that joined tells it apart by itself: it is the space holding the
person's recovery entries; failing that, the one space that grants the
person and nobody but the person's devices; among several such spaces, the
one the person's first device founded, since that device founds the
personal space first. It names none this way while a space it was welcomed
to is still on its way, which may be the personal space. When that first device founded two or more such
spaces before any sheet or passkey existed, `Device::personal_space` stays
`None` on the joined device, and `Device::confirm_personal_space` tells it
which one it is, as `personal_space` gives it on the device that made the
person. It takes only a space that could be the personal space, and keeps
the answer at rest. An application passes the answer through what it
already has between the devices, such as an account's server; two devices
with neither a server nor a channel of the application's own between them
cannot settle it this way.

The recovery agent extension adds one more route, with a waiting period
the person can veto. With the `ext-recovery-agent` feature, a device names an agent with
`Device::name_agent`, from the keys and proof the agent returns
(`AgentKeys::new`), and gives the agent the returned list events. The agent
signs its proof for the device that names it, so it needs that device's ID
(`Device::id`) with the person ID and the personal space ID; a
device the agent later adds signs its proof for the agent in the same way.
`Space::agent_policy` and `Device::spaces_forbidding_agents` say which spaces
forbid agents, which the person is told before naming one, and
`Device::veto` revokes a device an agent added (`Event::AgentAdded`). See [identity.md](spec/identity.md) and
[ext-recovery-agent.md](spec/ext-recovery-agent.md).

## Key sets

Each device holds a continuity key, an SLH-DSA-SHA2-192s key derived from
its identity seed, beside its Ed25519, ML-DSA-65 and X-Wing keys. Its
key-set statement names all four by their hashes, under its device ID, and
is signed with the device's hybrid signature. A device writes it in each
space where it writes units, as a unit of type `frasil:key-set` in the
system stream, sealed as any unit: just before its first unit there, in
the same commit, and once per space. It writes none before a roster, key,
storage or device-list event, so an administrator whose first write
admits or removes a device writes its statement with its first unit
after, and a device with `read` writes none. A record of the space's own
keeps the `seq` of the statement written there, so a checkpoint, a
restart or forgetting a past brings no second one. Forgetting the space,
or dropping it for the device's own erasure, forgets that record too, and
a device that holds the space again writes its statement there once
more. frasil-identity's `passkey::continuity_key` derives a passkey
member's continuity key from its PRF output; the client signs only
device-list events with a passkey member, and a device list carries no
statement. Every replica that keeps
and opens one of those units checks the statement and pins it, by device
ID, at rest; a peer opens none. A replica that knows no key sets keeps,
forwards and serves the unit as any unit of the system stream, and finds
its content of a type it does not know; no verdict reads a pin. A device
admitted without history opens none of the statement units written
before its admission, and pins a device from the next statement that
device writes in a space they share. See [crypto.md](spec/crypto.md),
2.7, 3.11 and 3.12.

A second valid statement of one device that contradicts the pin gives
`Event::KeySetConflict` (`"keySetConflict"` in the browser package, and
`KeySetReport::Conflict` through `Device::key_set_reports` in the Swift
and Kotlin bindings), with the member and the statement's `seq`. The pin
stays, nothing else changes, and it is no evidence of a fork: that device
signed two key sets, or its keys are in other hands. The pin keeps the
first 8 such statements at rest, and `Device::key_set_conflicts`
(`keySetConflicts`, and `key_set_conflicts` in Swift and Kotlin) gives
them again, after a restart or a report the application missed.

A replica checks each statement unit it opens in the commit that keeps
it, and one it could not open in the first commit after its keys changed
that opens it. A unit it cannot open is no error, and a content longer
than 4,083 bytes, the largest statement, is refused before it is decoded.
The statements of a space that no check has run on, as when a store kept
them with no pin, are checked and pinned at the space's first need: the
first commit that keeps its events, or the first question about a pin. A
statement the replica knows valid, as the one its pin at rest holds, is
not verified again, so reopening a device does not verify the statements
it pinned before; and a replica verifies at most 16 statement units of
one device in one space while it runs, the first in the order of that
device's chain there, where the device's own statement unit comes before
its other units, and ignores that device's later ones there. A device's statements are indexed by `seq`, and those that
wait for the device's keys are one entry.

A statement unit is a unit of the system stream, which a replica judges
with the space's own events: a device's first unit in a space, with the
statement unit before it, makes every replica that keeps the space
resolve it in full once, as any unit of the system stream does. Change
feeds then report everything in that space as changed once
(`RecordChange::All` for a Records stream), and an application reads it
again. See [crypto.md](spec/crypto.md), section 4, "What statements cost
others".

Before its first statement, a device checks that its continuity key
derives as the specification says. The check takes some 200 ms natively,
and runs once per device: its own pin at rest shows that the check
passed, and a device that opens with it only derives the key again (some
20 ms). Natively both start in the background as the device opens, off
the async runtime's workers and outside the device's lock, so no read,
ingest or other write waits for them; a write right after opening that
comes before they end waits for them before it starts. A failed check
gives `Event::BadDerivation` (`"badDerivation"`) at the first write that
would carry the statement, and the device writes no statement while it
is open. In a browser the derivation and the check run at the first
write, on the thread that runs the client, before the write takes the
device's lock, so a page that cannot spare the thread runs the client in
a dedicated worker ([WebAssembly](webassembly.md), "Clocks, storage and
threads").

A `frasil:features` unit of the system stream is a feature statement: the
features a device implements and those an administrator says the space is
going to need, by number ([overview.md](spec/overview.md), 5.6). A device
writes its own with its next unit in a space, just before it in the same
commit and after its key-set statement when that goes too, whenever the
latest statement of its own that it holds there does not state the
features its build implements: so once in each space where it writes,
and once more after an update that changes them or if it no longer holds
its latest. It states what it implements and repeats the needs its latest
statement names, adding none, and never states its application's version;
opening a space, and a member at `read`, write
nothing, and a statement unit is never re-submitted. A replica
reads, of each device that did not fork, its latest statement by `seq`,
whatever the unit's verdict, and counts the needs of those that hold
`administer` in its view; it ignores keys it does not know and content it
cannot read. A need this build lacks makes `Space::update_state` `Soon`,
which changes nothing else: no unit is refused, held or delayed because of
a statement. `Space::device_features` (`space.deviceFeatures()`) lists,
for each device that reaches the space, its level and the features its
latest statement states, and the features the space is going to need
that it leaves out; an application shows a device that states none, or
lacks any of those, as "not confirmed", not as out of date. For each
checkpoint that waits for votes, `Space::checkpoints` gives the features its record uses and the
administrators it waits for that have not stated them. A
replica that knows no feature statements keeps and forwards the unit as
any unit of the system stream. See [units.md](spec/units.md), 2.12 and
3.11, and [Checkpoints](checkpoints.md), "Soon and now".

## Knowing where a device stands

When a connection starts to sync a space, each side lists what it holds
(`Heads`), and each sends the other what it lacks ([units.md](spec/units.md),
3.14 "Sync", "The exchange"). Once a device holds everything the other side
listed, and the connection stays up, what arrives after is pushed as it is
stored. So a device can say, with no polling and no new message, whether it
is **caught up**: it holds every event a connected source listed when its
sync began. A source is an always-on peer that granted the space with the
fetch right on a connection now, while the space's sync with peers is not
paused, or a member's device on a member connection whose attach both sides
admitted.

```mermaid
stateDiagram-v2
    [*] --> NotYet
    NotYet --> CatchingUp: a source connects
    CatchingUp --> NotYet: every source lost before any was caught up with
    CatchingUp --> CaughtUp: everything each source listed is held
    CaughtUp --> CatchingUp: another source lists more
    CaughtUp --> Away: every source lost, moved or paused
    CatchingUp --> Away: every source lost, moved or paused
    Away --> CatchingUp: a source connects again
```

- `Space::sync_status` gives the state, each source (`SyncSource::Peer` by
  the URL given to `Device::connect`, `SyncSource::Member` by its ID) with
  whether it has listed and whether the device holds all of it, when the
  device last became caught up and with whom, whether sync is paused, and
  the count of the device's own changes still to send. That count is no part
  of the state: a device can be caught up with changes of its own to send.
- An event counts once it is placed, or held as its base's stub, or, for a
  stream the device does not hold, as a checked witness. One waiting for a
  parent does not count until the parent arrives. Events that arrive by any
  route count: from another source, a member, or a file.
- A lost transport, a peer's `moved`, a forgotten space, a closed connection
  and a pause drop the source at once. After a redial the device is caught
  up again only once the new exchange's list is held, not on what it held
  before. A second source that lists more than the first keeps the space
  catching up until the device holds that too.
- `Space::wait_caught_up(within)` returns as soon as the space is caught up,
  at once when it already is. It fails with `Error::Timeout` after `within`,
  as with a peer that is never reachable, and with `Error::NotAllowed` at
  once when the device closes. `Space::wait_caught_up_with_peer` waits for a
  peer's word, not a member's.
- `Space::observe_sync` follows the status, and `Event::SyncChanged` reports
  each change of the state, and only those. The events tell changes: a
  screen that shows the state reads `Space::sync_status` or observes it.

```rust
device.connect("https://peer.example.org").await?;
let space = device.space(space_id).await?;
let status = space.wait_caught_up(Duration::from_secs(30)).await?;
// Every event the peer listed is here: show the space as up to date.
```

What it cannot say: that the source itself holds everything (a peer that
another device has not reached yet, a member that was offline), or that
nobody has changes still to send. `SyncStatus::sources` names the sources,
so that a screen can say with whom the device is caught up. A connection
that stopped carrying without closing counts as connected until its
keep-alive finds out, so for that long a space may still read caught up.
An event a source listed that the device never comes to place, such as one
the source then does not serve, keeps the space catching up while that
source is connected: its entry in `sources` stays listed and not caught up, and a
wait times out. It covers
events, not file bytes, which arrive as they are read or kept, and not an
index, which is brought up to date after the wait (see [index.md](index.md),
"Opening and keeping it current"). Nothing of it is kept at rest: each time
the device opens, a space starts as not yet.

`PeerStatus::caught_up`, on a connection's status, is older and says less:
the spaces in which the device held, at least once on that connection,
everything the peer listed. It stays set across a lost transport.

In the browser package these are `space.syncStatus()`, `space.isCaughtUp()`,
`space.waitCaughtUp(withinMs)`, `space.waitCaughtUpWithPeer(withinMs)`,
`space.observeSync()` and the `syncChanged` event; in the Swift and Kotlin
bindings, `syncStatus`, `isCaughtUp`, `waitCaughtUp(withinMs)`,
`waitCaughtUpWithPeer(withinMs)`, `observeSync(listener)` and
`syncReports(listener)`.

## Writing straight after opening

A device opened from a store that may have been restored from a backup
could hold an older copy of its own chain. If it signed from there, it
would give a new event a sequence number it had already used, and the
other replicas would hold two events at one place: a fork, which voids the
device from that point on. So a device that opens as restored signs in a
space only once it has fetched its own newest events there from a peer or
a member, and until then every write in that space fails with
`Error::SyncBeforeWriting` (`sync_before_writing` in the browser package).

Whether a device opens as restored follows from its restore mode (`Options`;
see [at-rest.md](spec/at-rest.md), "Continuity"):

| Restore mode | Opens as restored |
|---|---|
| `device-bound`, with a slot that no backup restores | when the store is older than the slot says, as after a restore, or after a crash between the two |
| `never-restored` (the browser's default) | never |
| `none` (the default for `Storage::directory`) | at every open |

A write straight after opening can therefore be refused. Wait for the
device to sync the space before writing, or retry on the error:

```rust
let device = Device::open(Storage::directory(&dir), &unlock_key).await?;
device.connect("https://peer.example.org").await?;
let space = device.space(space_id).await?;
space.wait_write_ready(Duration::from_secs(30)).await?;
let note = space.document(note_id).await?;
note.edit(|doc| doc.get_text("body").insert(0, "Hello")).await?;
```

- `Space::is_write_ready` says whether no edit there waits for something
  that ends by itself.
- `Space::wait_write_ready(within)` returns at once when none does, and
  otherwise once what the edit waits for has arrived on the device's
  connections. It fails with `SyncBeforeWriting` when that takes longer
  than `within`, as when no peer or member that holds the space is
  reachable.
- `Space::observe_write_ready` is the same answer as an observed value,
  for a screen that disables editing while it is `false`, and
  `Event::WriteReady` reports each space as it becomes writable after a
  restore.
- `Space::write_state` says why: `Ready`, `Waiting(reason)` or
  `Refused(reason)`, and `Space::observe_write_state` follows it.

In the browser package these are `space.isWriteReady()`,
`space.waitWriteReady(withinMs)`, `space.observeWriteReady()`,
`space.writeState()`, `space.observeWriteState()` and the `writeReady`
event; in the Swift and Kotlin bindings, `isWriteReady`,
`waitWriteReady(withinMs)`, `observeWriteReady(listener)`, `writeState`
and `observeWriteState(listener)`. The device may read, and receive
changes, the whole time; only its own writes wait.

A restore is one of several waits. Every edit in the space fails, and
`is_write_ready` is `false`, while `write_state` is `Waiting` with one of
these reasons; each ends by itself once the device has synced or the space
has moved on:

| Reason | While | An edit fails with |
|---|---|---|
| `SyncFirst` | the device was opened as restored and has not synced the space since | `SyncBeforeWriting` |
| `OwnChanges` | the device lacks events it signed there itself (below) | `SyncBeforeWriting`, or `NotAllowed` |
| `Opening` | the device cannot open the space yet: it waits for the space's keys, or for a member's snapshot of a space it reaches "from now on" | `NotAllowed` |
| `RotationDue` | the space owes a rotation for a member it lost | `RotationDue`, or `SyncBeforeWriting` |
| `Checkpoint` | the next edit would build on a checkpoint the device does not accept yet, or the device waits for a checkpoint's envelope or body to tell which checkpoints the edit follows | `NotAllowed` |

`is_write_ready` stays `true` where waiting does not help, and
`write_state` is then `Refused` with the reason: `ReadOnly` (the device's
level is below `write`), `NotMember` (as after its removal), `Left` (it
sent a leave request) or `UpdateRequired` (the space needs a later version
of Frasil). So a `false` is never a refusal: show "opening…" or
"syncing…" while an edit waits, and "read-only" only for `Refused`.
`is_write_ready` can turn `false` again while the device is open, as after
a member is removed, so observe it rather than read it once. Neither
answer covers one document alone: an edit of a released document, or of
one that lacks its past, fails with that document's own error.

The observed values are read again at each change of the space, and when
the device sends a leave request there. A rotation the space owes because
of a change elsewhere, as a person revoking a device or a space it grants
losing a member, shows in them at the space's next change; `write_state`
and `is_write_ready` answer at once, and an edit made meanwhile fails with
`RotationDue`. For a space the device no longer holds, `write_state` fails
with `UnknownSpace`, as an edit does, and `is_write_ready` is `true`:
nothing there ends by waiting.

All of these also say `false`, or wait, in a space where the device's store
lost events the device signed itself, so that it would not keep the next one:
its last event there, which nobody had acknowledged, or an earlier one with
nearly as many waiting after it as a device keeps. Writes fail with
`SyncBeforeWriting` until a peer or a member hands the events over. Where none
holds them, the device cannot write there again and takes part as a new device.
`Event::WriteReady` does not report this.

A device that holds only some of a space's streams receives units of the
other streams only as checked witnesses. It keeps at rest those that its
removals, key rotations and other space events rest on, those a space
event names first, at most 8,192 signed units and 64 MiB in a space, and
deletes each once its stream is opened or nothing rests on it, so that it
holds the same members after a restart.

Any device can still be opened with a space event in its store that it
cannot place yet and may have placed before: a partial device whose store
was written by an earlier version, or whose witness was past those bounds;
a store that a partial device wrote, opened as a full one; or a device
that stopped while it was still fetching the event's parents. If that
event's author ever administered the space, the device waits for it
before it changes members or keys there, since a grant or a rotation
signed meanwhile could hand its keys to a member it had already seen
removed. It waits the same way in every space whose keys reach that
space's members: a restricted space under it, a carve-out of it, a space
it is granted to, and so on in turn. So an administrator of a team
granted to a space, or of a space's parent, can make a device wait in
that space, though it holds no right there. Meanwhile it reads and edits, and
`isWriteReady` stays `true`, but an admission, a grant, an invite link, a
key rotation or the removal of another member fails with
`SyncBeforeWriting`, which names the space the call was for and not the
one that waits. The device fetches the missing events by ID on its next
sync with a peer, or with a member that holds them, and the wait ends by
itself once they are placed; try the call again after that sync. No event
reports the end of this wait. An event that hands this device the key
of its own rotation does not hold it back, if the device holds no such
key and no event it signed itself waits too: the device can then tell
that it never placed that event, and holds back only as for an event it
cannot judge yet, below. Otherwise, if nobody holds those parents
any longer, the wait does not end. That fails safe, since no key reaches
a removed member, but it lasts, and if this was the only device that
administers the space, nobody can change its members any more. Another
device waits too only if it restarts holding such an event
([units.md](spec/units.md), 3.15 "Partial replicas").

A device can also receive an administrator's space event before what it
needs to judge it: events after a checkpoint arrive before the
checkpoint's record object, or an event before its parents. Such an
event may remove a member that the device still counts, so the device
waits for it in the same way, in the same spaces, before it changes
members or keys: an admission, a grant, an invite link, a rotation, a
checkpoint, a key delivery, a top-up of body keys or the removal of
another member fails with `SyncBeforeWriting`. It fetches what is
missing by itself, and the wait ends as soon as the event is judged. A
call through `Space` that changes members waits up to five seconds for
that before it fails, which covers the usual case of a record object a
moment behind its checkpoint. What the device held back by itself it
does later without being asked again: its upkeep makes a heal, a
cascade or a delivery in its next round, a person's new device or new
recovery key is linked at once and reached in that space by upkeep, and
a welcome request stays in the mailbox until the device can answer it.
Its own removal, the claim of an invite link, its votes and every edit
go through meanwhile, except in a space that owes a rotation for a
member it lost, where edits wait for that rotation and fail with
`SyncBeforeWriting` too.

The wait is bounded. Each administrator's events hold the device back
for 60 seconds at most. The events of all those that administer a space
hold it back for 180 seconds at most, and those of all that administered
it and no longer do for 60 seconds more, kept apart, so that removed
administrators spend nothing of the wait for an administrator's event.
Time is counted in whole seconds of the device's clock, and time comes
back a second for every ten that pass while none of them holds it back.
An event that outlasted the time it had never holds the device back
again. Over a long time, the administrators of a space, present and
past, together can hold a device back for about two seconds in eleven,
so neither they nor a peer that keeps a record object back can stop a
device from changing members. Past that the
device acts on the members it counts
([roster.md](spec/roster.md), 3.18 "Handing out keys while an event
waits"). The time is kept in memory, and a start gives it back in full.

When another pseudonym holds this device's administrator slot, `SlotHeld`
(`slotHeld` in JavaScript) names the space and holding root or enrolment,
identifies the holder as another installation of this device, another device,
or unknown, and says whether this device's erasure waits on it. A residue
has no keys and reports unknown. It keeps asking peers, without requesting
a welcome for a slot the cut names as held. Use the other installation to
administer, or ask another administrator to disown the slot and grant a new
one. An occupied slot cannot be enrolled again.
