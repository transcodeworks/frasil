# Welcomes the application answers

A device can be admitted to a space without anyone using it asking: an
administrator of a space the device already shares admits it to another
(`Space::admit_member`, `Space::grant_person`), and the welcome reaches the
device in its mailbox at a peer, or over a member connection with the
administrator's device. By default the device checks such a welcome and,
when the checks pass, keeps the space: it is listed, opened and synced at
once.

An application that wants its person to see such a space first opens the
device with a **welcome policy** that holds it instead. The device still
checks the welcome in full, so that what it shows is verified, then keeps
the space aside until the application accepts, ignores or declines it.
Uses include:

- asking the person before a space shared by someone else appears among
  their own;
- an inbox of shares, with who shared each and at what level;
- a device that syncs only what its person chose, not whatever any member
  of a shared space grants it.

The specification is [admission.md](spec/admission.md), 3.10 Welcomes, "A
welcome held for the application", and the records at rest are in
[at-rest.md](spec/at-rest.md). The policy is part of `frasil`'s default
build, the browser package and the native bindings. Nothing changes on the
wire: the granter and every peer see what they would see of any device,
and a declined space sends what a member that leaves sends (see
[Declining](#declining) for what that shows).

## Opening a device that holds welcomes

```rust
use frasil::{Device, Options, Storage, WelcomePolicy};

let device = Device::open_with(
    Storage::directory(path),
    &unlock_key,
    Options::new().welcome_policy(WelcomePolicy::HoldUnrequested),
)
.await?;
```

`WelcomePolicy::FollowAll`, the default, keeps every space whose welcome's
checks pass. The policy is not stored: give it at each open. It decides
only what arrives after the open, so a space held stays held whatever
policy the device opens with next.

In the browser package the option is `welcomePolicy: "holdUnrequested"` of
`Device.open`; in Swift and Kotlin it is `DeviceOptions.welcomePolicy`.

## What is never held

These spaces are kept as if no policy held:

- a space the device takes up by a route of its own: a code it joined
  with, an exchange through a peer, an invite link, a space file, a
  person's new device joining the person's spaces;
- a space restored after the device's own erasure;
- a space the application **expects**: it called `Device::expect_space`
  with the space's ID before the welcome's checks passed, such as after
  asking for access to it. The device keeps the expectation at rest until
  a welcome or a route of its own brings the space, or for 30 days on its
  timeline since the application last named it, and keeps at most 4,096,
  the oldest out first. Naming a space the device keeps already expects
  nothing, and naming a held one accepts it;
- a space whose grant was signed by another device of the device's own
  person: a person's devices follow one another's spaces. A device removed
  from the person still counts as one of the person's on a device that has
  not received its removal yet.

A grant of the device's person, rather than of the device, reaches each of
the person's devices: each one that holds welcomes holds the space
separately, and the person answers it on each.

## Seeing what is held

```rust
for welcome in device.held_welcomes().await {
    println!(
        "{} granted {:?} at {:?}, held for {:?}",
        welcome.space, welcome.granter, welcome.level, welcome.held_for,
    );
}
```

Each `HeldWelcome` says what the device verified by the space's roster and
descriptor: the grant that reaches the device and the device that signed
it, the person whose device list vouches for that device when the device
holds the list, whether the grant is of the device's person rather than of
the device, the level, the history mode, the kind the application gave the
space (`Space::kind`), whether the space is unhosted, how long it has been
held, and whether the device forgot or ignored the space before. The grant's
`label` and `via` are what the granter wrote; nothing checks them.

A welcome collected from the mailbox (`Device::receive_welcomes_via_peer`)
reports what became of it in a `SpaceAdmission`: one held has `granted`
false, its `result` the error class `Held`, and `hold` set to
`WelcomeHold::Held`; one whose checks passed while every slot was taken
has `hold` set to `WelcomeHold::Full` (see Limits). The browser package's
`hold` is `"held"` or `"full"`, and absent otherwise.

The device's events say when a welcome is held, `Event::WelcomeHeld`, and
when a welcome brought a space that is now the device's,
`Event::SpaceWelcomed`, whether it was kept at once or accepted once held.
The browser package's events are `"welcomeHeld"` and `"spaceWelcomed"`; the
native bindings' `WelcomeListener`, given to `welcomeReports`, hears
`held(welcome)` and `welcomed(space)`. The events of a decline are under
[Declining](#declining).

A held space is in no list of spaces, `Device::space` does not open it,
and no event names it but `Event::WelcomeHeld`. The device signs and
acknowledges nothing in it, offers it on no member connection, shows it to
no peer and dials no member for it, so that to the granter and to peers
its check is still running, or failed. It is kept at rest and survives a
restart. Its entry on the forgotten list, if it had one, stays until the
application answers.

## What a held space holds

A held space holds what its check took. For a welcome from the mailbox,
that is what the device fetched from peers until the checks passed. For
one handed over a member connection, the connection goes on taking what
the other side offers until it holds what that side last sent, or for at
most 60 seconds, then ends the space's attach. Either way it holds the
welcome, its past for a grant with history, or the newcomer's snapshot and
what follows it for one from now on, so that once accepted the space reads
offline what was written until then.

There is no bound in bytes. A check fetches the content of blobs only on a
device that keeps every blob (`Options::keep_all_blobs`); otherwise a held
space holds events and Frasil's own objects. Blobs, and anything written
after the attach ended, arrive once the space is accepted, from the next
member or peer the device syncs it with.

After that the device learns nothing more of a held space, its removal
included, until it is accepted. Accepting then takes in whatever it
learns, a removal of the device or of the granter included, as for any
space. A held space that the roster the device holds no longer shows
reaching the device or its person, as after the device's person changed,
is forgotten as a welcome whose checks failed: every space listed is one
the application can answer.

## Answering

```rust
let space = device.accept_welcome(welcome.space).await?;
```

Accepting makes the space the device's as if its welcome's checks had just
passed: listed, opened, offered on member connections and shown to peers
by the rules of any space, unhosted spaces included. It needs no
connection, no peer, and nothing more of the device that granted it.

```rust
device.ignore_welcome(welcome.space).await?;
```

Ignoring forgets the space as `Space::forget` does, in one step: it goes on
the forgotten list (`Device::forgotten_spaces`), with what its entry there
remembered if it had one, and nothing is sent. The same
grant's welcome, which may still wait in the mailbox or on the granting
device, then costs no fetch. A new grant's welcome is checked again, and
held again; its `forgotten_before` says the device had forgotten the space.
`Device::unblock_forgotten` lifts that as for any forgotten space.

A route of the device's own that takes a held space up, such as a code for
the same space, forgets what was held and starts afresh.

## Declining

```rust
device.decline_welcome(welcome.space).await?;
```

Declining forgets the space as ignoring does, onto the forgotten list, and
also asks the space to remove the device, so that its members learn of it.
From the held space's roster the device signs a leave request for each
member by which the space reaches it, the device and its person, as
`Space::leave` does, and seals each to the space's administering devices
whose keys it holds, at most 64, those that may remove the members first.
It needs no connection: one commit keeps the requests, a deposit of each
at each peer the welcome named, and the decline. The device's upkeep then
deposits them, collects its device mailbox at those peers for the
answers, and each member connection with a device they are sealed to hands
them over, for up to 30 days.

An administering device takes the requests as any leave request: it
removes the member and acknowledges each request. The specification is
[admission.md](spec/admission.md), 3.10 Welcomes, "A declined welcome",
and 3.17 Leave requests, "At a decliner".

What declining costs, beside ignoring:

- A request for the device's person asks for the person's removal, which
  takes the space from each of the person's devices, those that accepted
  it included. A grant of the person reaches the device through the
  person, so declining it on one device declines it for all.
- Taking the space up again under the same grant, by accepting it held
  again, expecting it, a route of the device's own or taking it off the
  forgotten list, ends a pending decline, but a request an administering
  device already took still removes the member while the member holds
  the grants it names.
- Ignoring sends nothing. Declining dials the peers the welcome's signer
  named, up to 8, for up to 30 days or until the decline is settled: they
  learn the device's network address, and from its collection its device
  ID, though it never accepted the space. The upkeep collects at those of
  them it is not connected to after its connected peers and does not wait
  for those collections: at most 8 run at once for all declines, each
  ends within 30 seconds and closes its connection, and a peer is asked
  again a minute after it answered, or after a wait that grows from a
  minute to an hour when it failed, refused or did not answer in time. A
  peer that takes the connection and never answers delays nothing else
  the device does.

What members and peers see is a member that left by request and its
removal, and nothing that tells a decline from a leave, but for a device
granted `administer`: `Space::leave` refuses such a device, which leaves by
lowering itself, while declining asks for its removal too, so the
administering devices that open its request can tell it comes from a
decline. Only an administering device of at least its rank can act on it.
Until one does, the device is still an administering device of the space
to the others: their leavers seal requests to it, which it drops, since it
no longer holds the space, and if no other administering device has a
rank of at least its own, nothing removes it and the decline ends
unconfirmed.

### Where a decline stands

`Device::declines` lists each decline the device keeps, the oldest first:

- **pending**, while its requests are carried;
- **confirmed**, once, for each request, a device it was sealed to
  acknowledged it. The device holds no roster of the space once it forgot
  it, so it trusts those devices, which were the space's administering
  devices when it declined: one lowered since could confirm a removal
  that did not happen;
- **unconfirmed**, once 30 days passed on the device's timeline with a
  request unacknowledged. The device then carries the requests no more.

A settled decline is listed for 30 days more. `Event::WelcomeDeclineConfirmed`
and `Event::WelcomeDeclineUnconfirmed` tell each outcome at most once; an
application that is not listening then, or a device that stops just after
the commit that settled it, misses the event, and `declines()` still shows
the outcome. The browser package's events are `"welcomeDeclineConfirmed"`
and `"welcomeDeclineUnconfirmed"`; the native bindings' `WelcomeListener`
hears `declineConfirmed(space)` and `declineUnconfirmed(space)`.

A new grant's welcome for a declined space is held again while the decline
goes on, and so is the same grant's once the application takes a settled
decline's space off the forgotten list: either is answered as any held
space, and declining it again replaces the decline.

### Errors

`decline_welcome` returns `Ok` once the decline is kept: a deposit that
fails goes again at the next upkeep, and a space the store could not
forget is held no more, and what is left of it is forgotten before the
space is taken up again or the decline settles, at the next upkeep, or
when the device next opens. It
declines nothing, and the space stays held with nothing signed or kept,
when:

- the space is not held (`Error::UnknownSpace`);
- the device holds no other administering device's keys to seal the
  requests to (`Error::NotAllowed`): when the only administering device is
  this one, or the others' keys are held nowhere;
- the requests would name no grant, or more than 64 (`Error::NotAllowed`);
- 64 declines are pending (`Error::NotAllowed`): one must be confirmed or
  unconfirmed first;
- the device has no way to send them (`Error::Connection`): a build that
  opens no member connection (without the `iroh` feature, such as the
  browser package), for a welcome that named no peer or an unhosted space.

A build with member connections still declines when the welcome named no
peer: its requests then go only over a member connection with a device
they are sealed to. If none is made in 30 days, the decline ends
unconfirmed with nothing sent.

## Limits

- At most `MAX_HELD`, 64, spaces are held, and each check under way that
  may end held takes a slot too. With every slot taken, the device takes
  no welcome it would hold: it follows and fetches nothing for it, and the
  welcome stays in the mailbox, or waiting on the granting device, until
  the application answers one and the welcome comes again. A welcome
  whose checks pass with every slot taken is reported `WelcomeHold::Full`
  and not taken again until a slot frees. Nothing held is let go to make
  room, and no timer ends a hold.
- An application that sees 64 held, or a `Full` report, should show its
  person that shares are waiting: each answer, accept, ignore or decline,
  frees a slot, and the welcomes that waited come again.
- At most 64 declines are kept, pending and settled: past it, a new decline
  takes out the settled one that settled first, and with 64 pending the
  device declines nothing.
- A device that keeps a space in memory only, as a guest that keeps
  nothing at rest, holds it in memory only, and a restart loses it; a
  decline of such a space, and its deposits, are kept in memory only
  too.
- While a held space waits, the granting device keeps its welcome waiting
  as for any device that has not signed in the space yet, for at most 30
  days.
