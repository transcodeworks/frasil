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

In a browser, `@frasil/client` has the same calls in TypeScript; see
[In a browser](#in-a-browser).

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
not JSON, and `me()`: this device's own value as an entry, in the shape
of the entries of `values()`, which never hold it. `space.ephemeral()`
carries the messages of `raw_channel("app")`.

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
them at once too: an always-on peer sends a connection that joins the
value it keeps of each device. Where that is the value this device held
before the loss, `age` goes on from when it last heard it, so a device
that has sent nothing for 75 seconds is not listed again.

## Staying connected

`Device::connect` opens a connection to an always-on peer, and the device
keeps it. When the peer closes it with `reconnect`, as when it restarts,
or the transport is lost with no close, as when the network changes or
the computer sleeps, the device opens it again by itself, as the same
`Peer`. It waits a random time before each attempt, under a bound that
starts at 5 seconds and doubles to a minute. Meanwhile
`peer.status().connected` is `false`, `reconnecting` is `true`, and
`lost` says why the transport was lost. The device syncs nothing through
that peer and is in nobody's list until the connection is back.

An event says when a connection stops carrying, carries again, or ends
for good:

```rust
use frasil::{Event, PeerChange};

let mut events = device.events();
while let Some(event) = events.next().await {
    if let Event::PeerConnection { peer, change } = event {
        match change {
            // `lost` is why, or `None` when the peer asked (`reconnect`).
            PeerChange::Retrying { lost } => show_away(&peer, lost),
            PeerChange::Back => show_connected(&peer),
            PeerChange::Ended { why } => show_ended(&peer, &why),
            _ => {}
        }
    }
}
```

`peer` is the URL as given to `Device::connect`. A connection that
carries when `connect` returns raises nothing, since that it returned
says so; one whose first transport the peer closed with `reconnect`
raises `Retrying` with no `lost` at once. No attempt to connect again
raises anything; `peer.status()` counts the transports lost (`losses`)
and the times it connected again (`reconnects`).
The device keeps only where a connection stands, not each change, so a
connection that is away and back before the device looks may raise
nothing; `Back` comes only after `Retrying`, and nothing comes after
`Ended` for that connection. Nothing is raised once `peer.close()` or
`device.close()` returned. The connections the device opens on its own
beside `device.peers()`, such as one that follows a space to another
peer, raise nothing either; one it opens as `connect` does, such as to
reach the peer of a link, is in `device.peers()` and raises its own.

The events tell changes, not where a connection stands. A reader that
starts while a connection is away gets no `Retrying` for it, and one
that falls far behind skips the oldest events. Read `peer.status()` for
where a connection stands now.

An application does not need to call `Device::connect` again for this.
The device keeps one connection per peer, so calling it again returns
the same `Peer`. While the connection is away after a loss, the call
makes it try at once, and returns once it is connected, or fails with
that attempt's error while the connection goes on trying. After the
peer's `reconnect`, the wait runs out as the peer asked.

The connection ends only when the application closes it, when the peer
closes it with a code other than `reconnect`, or when the peer runs
another version or revision. `PeerChange::Ended` says so, except after a
close, and `peer.status().closed` then holds the reason:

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
A transport can stop carrying data with no error, as when a router loses
its uplink or a network changes with no reset. Over the WebSocket of a
native build, a device that has heard nothing at all for 45 seconds, not
even the peer's keep-alive or part of a message, sends a WebSocket Ping,
and counts the transport lost when nothing arrives for 15 seconds after
it; the connection then opens again as after any loss. A Ping goes only
after a silence, so a device back from sleep sends one before it decides
anything, and a connection that survived the sleep stays. When the path
dies under a message the device is sending, the transport counts as lost
once nothing of the message was taken, and nothing arrived, for a
minute. Over iroh, QUIC's own keep-alive and idle timeout notice a dead
path.

A browser can send no Ping. A device there follows the browser's
`offline` and `online` events instead, in a page and in a worker: a
transport open when the browser reported the network gone is counted
lost at the `online` after it, with `lost` saying that the network went
offline, and the connection dials again at once, raising `Retrying` and
`Back` as for any loss. A page cannot tell whether such a transport
survived, so one that did is closed and opened again all the same, which
costs a handshake and presents its spaces again. An `offline` alone
changes nothing, since browsers sometimes report one wrongly and a
socket may survive it. A connection waiting to dial again, after a loss
or before its first transport, dials at once at any `online`, with an
`offline` before it or none, as when the page opened offline, and when
the page is shown again, since a hidden page's timers may run up to a
minute late. As for `Device::connect` on a connection that is away, the
wait after the peer's `reconnect` runs out as the peer asked, and
triggers that come together make one attempt, so one that comes while
an attempt is under way starts no other. A path that dies with no
`offline` event, as when a router loses its uplink while the computer's
own link stays up, is still found lost only when the browser's own
connection gives up or a write fails, which can take minutes. So is a
transport whose connection, when the `online` comes, is waiting for the
socket to take a message: it acts on the `online` once that wait ends. A
device given its own connector (`Options::connect_with`), the browser's
own `BrowserConnect` included, follows none of these events.

`Device::connect` fails when the peer cannot be reached: its error is how
an application tells a person that the address they typed is wrong. A
device that starts offline, or whose peer is down, calls
`Device::connect_when_reachable` instead. It returns at once, with a `Peer`
that has no transport yet and dials for its first by itself: at once, then
under the same waits as after a loss, for as long as it takes.

```rust
let peer = device.connect_when_reachable("https://peer.example.org").await?;
// `Retrying { lost: None }` is raised as the call returns, and `Back` once
// the first transport runs, as for a connection that was away.
assert!(!peer.status().connected);
```

It fails only for a URL the device may not use, such as plain `http` to a
host that is not loopback, and on a device that was closed. Take
`Device::events` before the call to see its `Retrying`. Meanwhile `connected` is `false` and
`reconnecting` is `true`; spaces the device creates or joins are presented
once the first transport runs, and values kept with `set` and `enter` go
as soon as it can carry them ([Offline](#offline)). A peer that refuses the device, as one of another version or revision
does, or that closes it with a code other than `reconnect`, ends the
connection as it ends one that had been open: `PeerChange::Ended`, with
`peer.status().closed` holding why. Called again for the same peer, it
returns the same `Peer`, and `Device::connect` on a connection that has
not carried yet makes it try at once, as after a loss, and fails with that
attempt's error: no attempt that fails raises an event, so this is how an
application reads why a peer is not reached, as at an address that names
no peer, which the connection goes on dialing until it is closed.

Member connections, from device to device with no always-on peer, come
back by themselves too. While the device is open, a member it keeps an
address of and is not connected to is dialed again after a random wait,
under a bound that starts at 10 seconds and doubles to 5 minutes while
the member does not answer, and starts over once a connection with that
member has held for a minute. Each member has a wait of its own, so one
that stays away does not slow the dialing of one that comes back. A
member on the local network, with local discovery on, is dialed as soon
as its announcement arrives. No event says so;
`space.connected_members()` lists who is connected now.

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

## In a browser

`@frasil/client` has the same channels and presence, in TypeScript:
`space.channel<T>(name, options?)`, `space.rawChannel(name)` and
`space.presence<T>(options?)`, and on a document `document.channel<T>(name,
options?)` and `document.presence<T>(options?)`. A browser reaches the
other devices only through an always-on peer, so its peer's `ephemeral`
extension must be on (see above).

The calls differ from Rust's in these ways:

- **`subscribe(callback, onError?)` returns a promise of the function that
  stops it**, not the function itself. The promise resolves once the
  subscription follows the channel: every message that arrives after that
  is handed to `callback`, and none from before, as in Rust, where
  `subscribe().await` returns once it follows. A function returned at once
  would leave a moment in which a message that arrived is missed, with
  nothing to tell the application. `onError` gets the error that ends it,
  if any. Await it: a subscription whose promise is dropped runs until the
  page closes. Where the stop function must be returned at once, as from
  an effect, stop it through the promise:
  `const stopping = pings.subscribe(show); return () => void stopping.then((stop) => stop());`
- **`watch()` returns a store**, an `Observable` of the list: `get()` gives
  `{ status, value }`, and `subscribe(listener)` its stop function. The
  status is `"loading"` until the first list is read, and the listener is
  called for that list too. The React, Svelte and Solid entries of the
  package take it as they take every other store. The same handle gives the
  same store, so `handle.watch()` can be asked for during a render.
  `channel()` and `presence()` make a new handle, and so a new store, at
  each call: keep the handle, as in `useMemo`, not the call.
- **`age` is in milliseconds.** The browser build counts it in whole
  seconds, so an age there is a multiple of 1,000.
- **`parse`** in the options checks what other devices send: a Standard
  Schema validator, or a function that returns the data or throws. What
  it refuses, and data that is not JSON, is skipped and counted in
  `invalidCount()`, a value read again once. Without it, JSON is taken to
  be `T` as it is.
- **`mine()`** reads this device's own value back from its JSON, without
  `parse`: a `Date` set comes back as its text.
- `send_to` is `sendTo`, and `invalid_count` is `invalidCount`. A raw
  channel narrowed to a document is `space.rawChannel(name).scoped(id)`.
- An error rejects with a `FrasilError` whose `code` is `too_large`,
  `invalid_input`, `not_allowed`, `left`, `session_ended`,
  `window_elapsed` or `not_online`, where Rust returns `TooLarge`,
  `Invalid` and the others.
- A connection is lost in a browser as anywhere, as when the computer
  sleeps, and the device does not open it again by itself
  ([Staying connected](#staying-connected)): `peer.status().closed` then
  holds the reason, and `device.connect(url)` opens it again. Until then
  the lists are empty, and nobody lists this device.

Data is the UTF-8 of `JSON.stringify`, which a Rust device's `serde_json`
reads, and the reverse. Two differences are of form and not of value:

- A whole-number float is written `120.0` by Rust and `120` by the
  browser. Each reads the other's: `serde_json` reads `120` into an `f32`
  or `f64`, and `JSON.parse` reads `120.0` as the number 120.
- The browser leaves out a field whose value is `undefined`. Rust reads a
  missing `Option` field as `None`, and writes `None` as `null`, which the
  browser reads as `null`: type such a field `T | null` in TypeScript.

Data that has no JSON, as `undefined`, a function or a `BigInt`, is
refused with `invalid_input` before anything is sent.

Other data is sent, and a Rust device whose type does not read it skips
it and counts it in `invalid_count`, with nothing to tell the browser. When
the same channel is read in Rust, keep to these rules in the browser:

- **Integers.** A Rust integer field reads the browser's whole numbers
  and refuses a number with a fraction, and a negative one where the field
  is unsigned. Round what Rust declares as an integer, as a pointer's
  `offsetX`. The browser reads an integer above 2^53 as the nearest number
  it holds: carry a larger one as text.
- **`NaN` and the infinities** are written `null`, by Rust too. A Rust
  `f32` or `f64` field refuses `null`; an `Option` of one reads `None`.
- **A missing field.** Rust refuses a value that leaves out a field which
  is no `Option` and has no `#[serde(default)]`: a field set to `undefined`
  in the browser is such a one.
- **Bytes and collections.** `JSON.stringify` writes a `Uint8Array` as an
  object of its indexes, and a `Map` or a `Set` as `{}`. A Rust `Vec<u8>`
  is an array of numbers: send `Array.from(bytes)`, or use a raw channel.
  A `Date` is written as its ISO 8601 text.
- **Text cut inside a character.** `name.slice(0, 20)` may cut an emoji in
  two, and `serde_json` refuses a string that holds half of one. Cut by
  character: `[...name].slice(0, 20).join("")`.

### Cursors, in a browser

```ts
const cursors = board.channel<{ x: number; y: number }>("cursor"); // board: a LoroDocument
// On every pointer move: at most 30 frames a second leave, the latest value winning.
canvas.onpointermove = (event) => void cursors.set({ x: event.offsetX, y: event.offsetY });

const store = cursors.watch();
const stop = store.subscribe(() => {
  for (const cursor of store.get().value ?? []) {
    drawCursor(cursor.from.device, cursor.data.x, cursor.data.y);
  }
});

// When the board closes:
stop();
await cursors.clear();
cursors.free();
```

Freeing the handle does not clear the value, as dropping it does not in
Rust: clear it first.

### A typing indicator, in a browser

```ts
const typing = chat.channel<boolean>("typing"); // chat: a Space
let idle: ReturnType<typeof setTimeout> | undefined;
input.oninput = () => {
  void typing.set(true);
  clearTimeout(idle);
  idle = setTimeout(() => void typing.clear(), 3000);
};

const store = typing.watch();
store.subscribe(() => {
  showTyping((store.get().value ?? []).map((value) => value.from.person ?? value.from.device));
});
```

### Presence, in a browser

```ts
const here = note.presence<{ name: string; colour: string }>(); // note: a LoroDocument
await here.enter({ name: "Ada", colour: "#7a5cff" });

const store = here.watch();
const stop = store.subscribe(async () => {
  // This device first, then the others: a list never holds this device.
  const me = await here.me();
  const everyone = [...(me ? [me] : []), ...(store.get().value ?? [])];
  showAvatars(everyone.map((entry) => ({ name: entry.data.name, level: entry.from.level })));
});

// When the note closes:
stop();
await here.leave();
here.free();
```

The store changes when the other devices do. This device's own `enter`
and `leave` are no change to it, so draw this device's entry again after
them.

### Messages, in a browser

```ts
const pings = chat.channel<{ text: string }>("ping");
const stop = await pings.subscribe((message) => {
  console.log(message.from.device, message.data.text);
});
await pings.send({ text: "to everyone connected" });
await pings.sendTo([target], { text: "to one device" });
```

### A hidden tab

The keep-alive runs on a timer of the page, and a browser slows the
timers of a page that is hidden, as a tab behind another. Chrome runs them
once a second at most, and after five minutes hidden it runs once a minute
those that follow one another in a chain. A keep-alive once a minute is
still inside the 75 seconds, with little to spare.

Measured: a tab kept hidden for six minutes in Chrome sent its value every
14 to 17 seconds throughout, and stayed in the other device's list, while a
chain of one-second timers in the same page ran once a minute after the
fifth. Other browsers were not measured. Do not build on a hidden tab
staying listed: show a device that goes and comes back as it is.

A page that the browser freezes or discards, as a phone may do to a tab in
the background, sends nothing more: the others drop it when its connection
closes, and after 75 seconds of silence otherwise. A discarded tab loads
again when it is shown, with nothing entered, and the application enters
again as on any load.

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
