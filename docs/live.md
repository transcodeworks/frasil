# Live channels and presence

Some things an application shares are worth nothing a few seconds later: a
cursor, a typing indicator, who has a document open. A **live channel**
carries them. What it carries is sealed under the space's key like
everything else, but it is never stored: it reaches the members connected
now, directly or through an always-on peer, and is gone after.
**Presence** is a live channel that says who is here.

The specification is [ext-ephemeral.md](spec/ext-ephemeral.md). The API is
behind the `ephemeral` feature of `frasil`, which is in its default build.
Messages and values are JSON of a type of the application's, so the
application also depends on `serde` with its `derive` feature.

An always-on peer carries live channels only when its operator turns its
`ephemeral` extension on; see [Through an always-on peer](#through-an-always-on-peer)
before you rely on one.

## Channels

`space.channel::<T>(name)` gives the channel of a space under a name.
`document.channel::<T>(name)` gives the same name narrowed to one document,
and `channel.scoped(stream)` to any stream: a narrowed channel and the
unnarrowed one never see each other's traffic. A name is 1 to 64 bytes of
UTF-8, with no control character, not only white space, and not beginning
`frasil/`, which names Frasil's own frames; any other name is refused with
`Error::Invalid`. Clones of a handle name the same channel.

A channel carries two things:

- **Messages**, fire and forget. `send` goes to every member connected now;
  `send_to` to 1 to 16 devices. `subscribe` gives the messages other
  devices send from the moment it returns. A message may be lost, may
  arrive after a later one, and is lost when nobody is connected.
  `send_to` chooses who is delivered a message; it keeps nothing secret.
  Every frame is sealed under the space's key, so any member's device
  that receives one can open it. Never send to some members what the
  others must not read.
- **Values**, one per device, the latest kept. `set` sets this device's
  value and `clear` clears it; `mine` gives it back. `values` gives the
  other devices' values held now, and `watch` yields them again after each
  change. A device that connects later receives the values already set.

Lists hold the other devices, never this one, in device ID order. Each
entry is a `ChannelValue`: `from` (the device, the person it belongs to
when this device knows it, and its level), `data`, and `age`, how long ago
this device last heard the value.

`space.raw_channel(name)` has the same calls over bytes, for data that is
not JSON. `space.ephemeral()` carries the messages of `raw_channel("app")`.

### Cursors

```rust
#[derive(serde::Serialize, serde::Deserialize)]
struct Cursor {
    x: f32,
    y: f32,
}

let cursors = board.channel::<Cursor>("cursor")?; // board: a Document
// On every pointer move: at most 30 frames a second leave, the latest
// value winning, so the handler can call it as often as the pointer moves.
cursors.set(&Cursor { x: 120.0, y: 48.0 }).await?;

let mut watch = cursors.watch();
while let Some(others) = watch.next().await {
    for cursor in &others {
        draw_cursor(cursor.from.device, cursor.data.x, cursor.data.y);
    }
}

// When the board closes:
cursors.clear().await?;
```

A value belongs to the device, not to the handle: dropping every handle
does not clear it, and the device goes on sending it every 15 seconds. A
device keeps at most 31 values in a space, and each name and document is
one, so clear a document's cursor when the document closes.

`watch` wakes only when who is listed or what they show changes, so the
`age` in a list is as of that list. To fade a cursor not heard for a few
seconds, read `values()` on a timer of the application's. `watch.next()`
gives `None` only once the device is closed, so the loop above does not
end when the board closes: run it in a task of its own, and drop the task
then.

### A typing indicator

```rust
let typing = chat.channel::<bool>("typing")?; // chat: a Space
typing.set(&true).await?; // on a keystroke
typing.clear().await?; // on send, or after 3 seconds with no keystroke

let mut watch = typing.watch();
while let Some(others) = watch.next().await {
    let who: Vec<_> = others
        .iter()
        .map(|value| value.from.person.unwrap_or(value.from.device))
        .collect();
    show_typing(&who);
}
```

`person` is `None` for a device the space grants by itself, as most are,
and for a guest: take the device then, as above, or the indicator leaves
those members out. A person with a laptop and a phone is two devices;
`person` lets the application show them once.

## Presence

`space.presence::<T>()` says who is here in a space, and
`document.presence::<T>()` who has a document open. Each device that is
here keeps a value of `T`: a name, a colour, what it is doing.

```rust
#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct Here {
    name: String,
    colour: String,
}

let here = note.presence::<Here>(); // note: a Document
here.enter(&Here { name: "Ada".into(), colour: "#7a5cff".into() }).await?;

let mut watch = here.watch();
while let Some(others) = watch.next().await {
    // This device first, then the others: a list never holds this device.
    let everyone = here.me().await.into_iter().chain(others);
    show_avatars(everyone.map(|entry| (entry.data.name, entry.from.level)));
}

// When the note closes:
here.leave().await?;
```

- `enter(value)` says this device is here. Called again, the new value
  takes the place of the old: there is one entry per device.
- `leave()` says it is here no more. The others drop it at once.
- `list()` and `watch()` give the other devices that are here, never this
  one. `me()` gives this device's own entry while it is entered, in the
  shape of the list's entries, to show beside them; `mine()` gives its
  value alone. A watch does not wake for this device's own `enter` or
  `leave`.
- An entry is a device, not a person. A person with a laptop and a phone
  is two entries, and this person's other devices are among the others.
  To show each person once, group the entries by
  `entry.from.person.unwrap_or(entry.from.device)`; `device.person()`
  gives this device's own person, and `device.id()` this device.
- Entering belongs to the device, not to the handle: dropping every
  handle does not leave. Leave when what the device entered closes, or it
  stays listed there for as long as the application runs.
- Entering lasts across a lost connection: each connection the device
  opens, or opens again, carries the value with no call of presence. The
  device opens a lost connection to an always-on peer again by itself:
  see [Staying connected](#staying-connected). Entering does not last
  across a restart: nothing of it is stored, and the application enters
  again.
- Presence is declared by the application, not derived from being
  connected. A device that syncs a space in the background is in no list
  until it enters.

Presence is the channel named `presence`: `space.channel::<T>("presence")`
is the same channel, and two applications that use the name with
different types see each other's values skipped. `invalid_count()` counts
what a handle and its clones skipped; a handle made anew starts at 0, so
keep the handle that reads.

## When a device is no longer shown

A device's value, and so its presence, goes from another device's list:

1. **At once** when it clears its value or leaves. The frame is signed, so
   no other member can clear it.
2. **At once** when its membership ends in the other device's view, with
   no frame from it.
3. **At once** when the connection that carried the value is lost, and the
   other device has no other path to it: a direct connection closes, or
   an always-on peer says the sender's connection is gone. While another
   path may still carry the sender, the value stays 17 seconds more, and a
   value heard in that time keeps it.
4. **After 75 seconds** with nothing heard of it. Each device sends each
   of its values again every 15 seconds, so a live device is never timed
   out, and a lost frame is repaired within 15 seconds.

So a device that loses its only connection sees the others leave its list
at once. Once it connects again the others list it at once, and it lists
each of them when that device next sends its value: within 15 seconds, at
the keep-alive, or sooner if the value changes. A value it held before
the loss does not return from the copy an always-on peer keeps.

## Staying connected

`Device::connect` opens a connection to an always-on peer, and the device
keeps it. When the peer closes it with `reconnect`, as when it restarts,
or the transport is lost with no close, as when the network changes or
the computer sleeps, the device opens it again by itself, as the same
`Peer`. It waits a random time before each attempt, under a bound that
starts at 5 seconds and doubles to a minute. Meanwhile
`peer.status().connected` is `false`, `reconnecting` is `true`, and
`lost` says why the transport was lost. The device syncs nothing through
that peer and is in nobody's list until the connection is back. No event
says so.

An application does not need to call `Device::connect` again for this.
The device keeps one connection per peer, so calling it again returns
the same `Peer`. While the connection is away after a loss, the call
makes it try at once, and returns once it is connected, or fails with
that attempt's error while the connection goes on trying. After the
peer's `reconnect`, the wait runs out as the peer asked.

The connection ends only when the application closes it, when the peer
closes it with a code other than `reconnect`, or when the peer runs
another version or revision. `peer.status().closed` then holds the
reason:

```rust
let status = peer.status();
if status.other_revision {
    // The peer runs another revision: connecting again meets it again.
} else if let Some(why) = status.closed {
    // Ended for good: tell the user, or connect again later.
}
```

`device.peers()` lists one connection per peer. One that ended stays
listed until the device connects to that peer again, which opens a new
connection in its place.
A transport that stops carrying data with no error, as on some network
changes, is found lost only when a write fails, which can take minutes.
The first `connect` still fails when the peer cannot be reached; nothing
retries a connection that never opened.

## Offline

`send` and `send_to` while nobody is connected return `Ok`, and the
message is gone. `set` and `enter` keep the value and send it as soon as a
connection can carry it, so they are safe to call offline: a pointer
handler need not handle a transient error. With no always-on peer, a device
sees exactly the devices it has a member connection with; in a space with
neither, nobody is ever listed.

## Who can send and receive

The channel follows the space's members, as each device sees them:

- **Every member receives**, at any level: the channel's key comes from
  the space's.
- **Every member sends, a reader included**, on every name. `from.level`
  is on every message and value, so an application that wants only
  writers' cursors filters on it; nothing stops a reader's frames.
- **A guest** sends while it may write. Outside its session, its window,
  or while not online, `send` returns its error and `set` keeps the value
  unsent.
- **A device that asked to leave** sends nothing: `send` returns `Left`,
  and `set` and `enter` keep the value unsent.
- **A removed member** is dropped by every device that knows of the
  removal, and its frames are refused there. A device that has not heard
  of the removal yet still shows it, and the removed member still receives
  frames from such devices until the space's keys rotate.
- **Two devices can disagree** for a moment, each judging by its own view
  of the members.

`from.device` is proven: the frame is signed by that device. The value is
whatever the device says. Presence is not an access log: a member can read
everything and never enter.

Errors from `send` come as `Error::Class` names, such as `TooLarge`,
`Left`, `SessionEnded`, `WindowElapsed` or `NotOnline`;
`Error::class_name` gives them.

## Through an always-on peer

An always-on peer relays a space's live channels among the connections
that hold the space's live right, and keeps the latest value of each slot
for a connection that joins later. It cannot read a frame: it sees the
space, a handle per value, the size rounded up to 256 bytes, and the
timing.

**The peer's `ephemeral` extension must be on, or nothing arrives, and no
call reports it.** It is off unless the operator names it in
`FRASIL_EXTENSIONS` ([Self-hosting a peer](self-hosting.md#extensions)).
With it off, `send`, `set` and `enter` succeed, and every other device's
lists stay empty but for the devices connected directly. A browser has no
member connections, so there nothing arrives at all. When nothing arrives
through a peer, check its extensions first: `frasil-relay check` prints
them.

The space must also be hosted at the peer: a device holds the live right
only where the peer stores the space. A space with no peer
([Spaces with no peer](unhosted-spaces.md)) carries its channels over
member connections only.

The peer relays at most 200 frames a second from one connection, over
every space, and queues at most 64 for a slow receiver; what is past
either is dropped and nobody is told. The throttle of `set` keeps a value
under it; `send` has none, so keep messages under about 50 a second.

## Limits

| Limit | Value | What the caller sees |
|---|---|---|
| Data of a message or value | 16,384 bytes of JSON | `TooLarge`; nothing is sent, and the previous value stays |
| Values a device keeps in a space | 31, over every channel; each name and document is one | `set` and `enter` return `TooLarge` |
| Devices a message goes to | 1 to 16 | `send_to` returns `Error::Invalid` outside that |
| Frames of one value | 30 a second, the latest winning | none |
| Keep-alive | every 15 seconds, for each value set | none |
| A value not heard | shown for 75 seconds | it leaves the list |
| A value whose connection was lost, with another path | shown 17 seconds more | it leaves the list unless heard again |
| A message reader behind | the device keeps the last 256 frames it accepted, every channel and every value together | `subscribe` skips what it missed; `watch` never does |
| Values a device holds of others | 32 per sender, 2,048 per space | past it, the device forgets a value of the sender that holds the most |
| Data that is not JSON of `T` | skipped | counted in `invalid_count()` |

Messages are not ordered and not reliable, and values are the latest per
device: a device takes a value only if it is newer than the one it holds.
An application that needs every message, in order, numbers and
acknowledges them itself, or writes them to a document or a table.
