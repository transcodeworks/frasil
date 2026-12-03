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
the space aside until the application accepts or ignores it. Uses include:

- asking the person before a space shared by someone else appears among
  their own;
- an inbox of shares, with who shared each and at what level;
- a device that syncs only what its person chose, not whatever any member
  of a shared space grants it.

The specification is [admission.md](spec/admission.md), 3.10 Welcomes, "A
welcome held for the application", and the records at rest are in
[at-rest.md](spec/at-rest.md). The policy is part of `frasil`'s default
build, the browser package and the native bindings. Nothing changes on the
wire: the granter and every peer see what they would see of any device.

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
`held(welcome)` and `welcomed(space)`.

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

Leaving a space the application does not want, so that its members learn
of it, needs the space: accept it, then `Space::leave`.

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
  person that shares are waiting: each answer, accept or ignore, frees a
  slot, and the welcomes that waited come again.
- A device that keeps a space in memory only, as a guest that keeps
  nothing at rest, holds it in memory only, and a restart loses it.
- While a held space waits, the granting device keeps its welcome waiting
  as for any device that has not signed in the space yet, for at most 30
  days.
