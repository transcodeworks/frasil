# Errors

Every failure of the client is one `frasil::Error`. It has a **code** for
programs and a **message** for people. Branch on the code, or in Rust on the
variant; show or log the message. The message's words may change from one
release to the next. The code, the variant and its fields do not.

This guide lists every code: what happened, what to do, and whether trying
the same call again can help. It is written to be read by people and by
programs that act on errors.

## Reading the code

In Rust, `Error::code()` returns the code, and `Error::class_name()` the
class of a failed check of the specification. Match on the variant where
you need its fields:

```rust
match note.edit(|doc| doc.get_text("body").insert(0, "draft")).await {
    Ok(_) => {}
    Err(error) if error.code() == "sync_before_writing" => {
        space.wait_write_ready(Duration::from_secs(30)).await?;
    }
    Err(frasil::Error::Class("Missing")) => show_not_arrived(),
    Err(error) => eprintln!("{error:#}"), // the message, then what to do
}
```

`{error:#}` prints the message followed by `Error::what_to_do()`, one
sentence an application can show.

In the browser package, every call throws or rejects with a `FrasilError`
whose `code` is the same string, with `class` for a failed check and
`whatToDo` for the sentence. `isFrasilError(error, code?)` tells one apart,
including one thrown by another copy of the package, which `instanceof`
does not:

```ts
import { isFrasilError } from "@frasil/client";

try {
  await space.attachLibrary(ticket);
} catch (error) {
  if (isFrasilError(error, "quota_exceeded")) showLibraryFull();
  else throw error;
}
```

In Swift and Kotlin, `FrasilError` has the cases `Failed`, `Unhosted`,
`Refused`, `StoreFull` and `WrongUnlockKey`, each with a `reason` that holds
the message and the advice;
`Refused` also carries `status` and `code`. The native bindings carry no
code for the other failures yet: they are `Failed`. No call of the native
bindings raises `WrongUnlockKey` yet, since they have none of the calls that
seal a device's keys again.

## Two kinds of code

- **A class of the specification**: a check of the protocol failed, and the
  code is the class's name in snake case, as the wire writes it
  (`malformed`, `missing`, `quota_exceeded`). `class_name()` in Rust, and
  `class` in the browser, give the class as the specification writes it
  (`Missing`). The specification's documents define them; overview.md,
  "Error classes", lists the shared ones.
- **The client's own failure**: the variant's name in snake case (`store`,
  `connection`), and `invalid_input` for `Error::Invalid`. These have no
  class.

A class and a variant can share a code. The class `Timeout` of an
admission (a pairing ran past its deadline) and the variant `Timeout` (a
call's deadline passed) are both `timeout`; only the class has a class
name. The browser package's `cancelled` is both the class `Cancelled` of an
admission and a call the application asked to stop, which has no class.

## The client's own failures

| Code | What happened | What to do | Retry helps |
| --- | --- | --- | --- |
| `store` | The device's store or its device-bound slot failed: the medium did, not a record. | Check that the store's location is writable and has room, then open the device again. | Once the medium works |
| `store_full` | The store, or a file the device writes, had no room for a write. The write that met it changed nothing; a call that writes in steps keeps the steps before it. | Make room on the device. In a browser, ask for persistent storage with `navigator.storage.persist()`. Then call again. | Once there is room |
| `wrong_unlock_key` | A call that seals the device's keys again (`make_person`, `join_person`, `join_person_via_peer`, `recover_from_sheet`, `recover_from_passkey`) was given another unlock key than the one the device was opened with. Nothing was changed. | Pass the unlock key the device was opened with. | With the right key |
| `conflict` | Another process of the same device committed to its store first. | Open each device in one process only. In a browser, another tab of the same device committed first. | No |
| `no_randomness` | The platform has no working source of randomness, so nothing was signed, sealed or wrapped. | Run on a platform with one. | No |
| `unknown_space` | This device does not hold the space. | Create it, join it, or use one that `Device::spaces` lists. | No |
| `unknown_stream` | This device does not hold the stream, or no adapter reads it. | Use a stream that `Space::streams` lists, or wait until its first change arrives. | After it arrives |
| `not_allowed` | The device may not do this now. Most often it may not act so in the space at its current view: it is not a member, or its level does not allow it. Also a call its own state rules out, such as one on a closed device or a peer URL that is not HTTPS. Nothing was signed. The message says which rule refused. | For a level, ask a member who administers the space for the one this needs; otherwise do what the message names first. | After the level or the state changes |
| `sync_before_writing` | The device must sync before it signs this: it was restored, it holds a change of members it cannot judge yet, or it lacks events it signed itself. Nothing was signed. | Connect to a peer or a member and let the device sync. `Space::is_write_ready` and `Space::wait_write_ready` tell when. | Yes, after syncing |
| `rotation_due` | The space must rotate its keys before this device writes there. | Stay connected: the space rotates by itself, then writes go through. | Yes, after the rotation |
| `adapter` | An adapter refused the change before it was written. | Change the edit so that it is a valid change. | No |
| `operation_too_large` | One operation of an edit is larger than any unit carries; nothing of the edit was written. | Write a long text with `Document::set_text`, put large data in a blob and keep its ID. | No |
| `connection` | A connection failed and nobody refused: the address did not resolve, nothing answered, the transport broke or stalled, or the peer failed with an HTTP status of 500 or more. | Check the address and the network, then connect again. | Yes, later |
| `peer_refused` | A peer, or a server in front of it, answered and refused: see [A refused connection](#a-refused-connection). | By its status or code: sign in again for 401, 403 or `credential_refused`; wait for 429, `rate_limited` or `busy`. | Not at once: the same call meets the same answer |
| `timeout` | A deadline passed. | Try again, or check the connection. | Yes |
| `delayed` | A deposit in a device mailbox, such as a welcome, was not accepted yet. The device keeps it and deposits it again by itself, for up to 30 days. | Nothing: `Event::Delivered` tells when a peer took it. | Not needed |
| `limit_passed` | A comparison's time limit passed, and the caller asked to stop there: nothing was written. | Give it a longer limit, or let it replace the part past the limit. | With a longer limit |
| `invalid_input` | An argument does not read; the message says which. | Pass a value of the form the message names. | No |
| `unsupported` | This build does not do what was asked; the message names the feature that does. | Build with that feature. | No |
| `released` | The stream is released: peers refuse its new units. | Restore it first, or write in another stream. | After a restore |
| `incompatible_data` | The store, or a space file, was written under another protocol revision. Nothing of it was read or changed. | Open a new device on an empty store; it gets what is shared back by sync. | No |
| `other_revision` | The peer or member at the other end runs another protocol revision. The connection ended. | Update this application or the peer. | No, until one is updated |
| `needs_later_version` | The space uses a hook a later document of protocol 1 defines. The device signs nothing more there; `Space::update_state` is `Now`. | Update the application; show the space as read-only and keep the text whose write failed. | No |
| `unhosted` | The space is unhosted and the call needs an always-on peer, or a member connection that is not there. Nothing was signed, sent or kept. | Do it in a space that peers host, or connect a member's device first. | No |

`Error::is_other_revision()`, and `isOtherRevision(error)` in the browser,
tell `incompatible_data` and `other_revision` together.

## A wrong unlock key

Opening a device with a wrong unlock key fails with the class `decrypt`
(`Error::Class("Decrypt")`), and so does opening sealed keys whose bytes are
damaged: the authenticated cipher that seals them refuses both alike, so no
one can tell them apart from the failure alone. A device that opened holds
its sealed keys in memory, where they are known to be whole, so the calls
that seal them again under a key they are given check that key first and
refuse another with `wrong_unlock_key`. Without that check, keys sealed
again under a wrong key would not open at the next start.

## A full store

`store_full` is raised where the medium says it had no room:

- SQLite's `SQLITE_FULL`, which it gives when the disk has no room for a
  write or the database reached its page limit;
- the operating system's "no space left" (`ENOSPC`) and "disk quota
  exceeded" (`EDQUOT`) errors, for the files a directory store keeps beside
  its database and for space files;
- in a browser, IndexedDB's `QuotaExceededError`, and a store the
  application supplies whose `commit` or `saveSealedKeys` rejects with an
  error named `QuotaExceededError` or whose `cause` is one;
- a store with no room for an object's parts after the device dropped what
  its cache holds to make some.

Before it fails a write of blob bytes a read fetched, the device drops cached
blobs to make room and writes again; a write it cannot do without, such as an
edit, fails at once. When the store still has no room for those bytes, a blob
with an open reader is read on through memory, and the read does not fail
for the store; only a fetch with no reader, as under `keep`, fails with
`store_full`. Some full media are not told apart, and fail as `store`:

- SQLite reports a disk quota that runs out under it as an I/O error, the
  same as a failing disk;
- a store the application supplies that fails in another way when it is
  full, with no `QuotaExceededError`;
- a medium that reports no room only when the data is flushed, after the
  write was taken, as some network file systems do.

## A refused connection

`peer_refused` means somebody answered, and said no. `connection` means
nobody did, or the peer failed. The two call for different things: a
person signs in again, or waits for the network.

`Error::PeerRefused` carries a `PeerRefusal` with three fields, and the
browser package's `FrasilError` has the first two:

- `status` (`error.status` in the browser): the HTTP status, 400 to 499,
  when a WebSocket handshake was answered so. `Error::peer_status()`
  reads it. A page never sees one: see below.
- `code` (`error.peerCode`): the peer's reason code as the wire writes
  it, when it closed the connection with a code or refused a request,
  such as `rate_limited`, `busy`, `credential_refused` or `not_found`.
  `Error::peer_code()` reads it. The module `frasil::refusal` names the
  codes, so that a comparison with a misspelt name does not compile. A
  code is lower-case letters, digits and `_`, 64 at most: a refusal whose
  code a peer wrote in another form carries none.
- `detail`: the transport's words, or the code again, for a log.

```rust
match device.connect(url).await {
    Err(error) if matches!(error.peer_status(), Some(401 | 403)) => ask_to_sign_in(),
    Err(error) if error.peer_code() == Some(frasil::refusal::RATE_LIMITED) => try_later(),
    Err(frasil::Error::Connection(_)) => show_offline(),
    Err(error) => return Err(error),
    Ok(peer) => use_it(peer),
}
```

It is raised when the handshake is answered with a status of 400 to 499,
when the peer closes the connection with a close code other than `done`
and `reconnect` (transport.md, "Close codes"), and when it refuses a
mailbox message, a deposit, an invite drop, a hold, a library attach or a
recovery's present with a reason code. A reason code that names a class of
the specification stays that class: a full library is `quota_exceeded`. A
close with `revision_mismatch` stays `other_revision`. A close with `done`
is the peer's normal close, and a call on a connection it ended fails with
`connection`.

`PeerStatus::closed_code`, and `closedCode` in the browser, is the code
the peer closed a connection with when such a close ended it, `done`
among them; `closed` keeps the words. `PeerStatus::refused` lists the
spaces whose present the peer refused, with its code.

A connection made with `Device::connect_when_reachable`, or one that lost
its transport, goes on dialing after a handshake answered 400 to 499, as
after any failed attempt: `Device::connect` on it answers with that
attempt's `peer_refused`.

**In a browser**, a WebSocket that fails to open tells the page nothing:
the browser hides the handshake's status, and a refused handshake looks
the same as no network. It is `connection` there, with the words "the
WebSocket failed". Close codes and reason codes do reach a page, so those
are `peer_refused` as elsewhere. An application that must tell an expired
sign-in from being offline asks its own server once, with `fetch`, whose
response shows the status.

## Classes an application acts on

Most classes mean that what another party sent was refused, and an
application only logs them. These are the ones an application usually
handles:

| Code | What happened | What to do | Retry helps |
| --- | --- | --- | --- |
| `missing` | What this needs has not reached this device whole: a document's state, an object's bytes, an event. | Let the device sync with a peer or a member that holds it. For a blob's bytes, ask `Blobs::availability` (`blobs.availability(id)` in the browser) why: nothing connected, or connected sources that do not hold them. | Yes, after syncing |
| `sealed` | The bytes are here but no key this device holds opens them yet. | Wait: the key arrives with the space's key deliveries. | Yes, after the key arrives |
| `quota_exceeded` | A library at the peer has no room for this space. This is the peer's library, not the device's own store. | Free room in the library, or attach the space to another. | No, until there is room |
| `already_member` | The device already holds the space, or the space already lists it. | Check whether it holds the space; if not, an administrator removes it and invites it again. | No |
| `mismatch`, `commitment_mismatch` | A person did not confirm the codes of an admission as the same, on either device. | Do not retry it. Check both screens, then start a new exchange. | No |
| `cancelled` | The other side, or this application, ended an admission before the device was admitted. | Start a new one. | A new exchange |
| `timeout` (class `Timeout`) | A pairing took longer than its deadline allows. | Start a new one and answer the code within it. | A new exchange |
| `expired` | An exchanged instant, such as an invitation's or a code's, is past. | Ask for a new one. | No |
| `too_large` | Over a size or count limit: a live channel's message or value over 16,384 bytes, or too many values held in a space. Nothing was sent. | Send less. | No |
| `left`, `session_ended`, `window_elapsed`, `not_online` | This device may not write in the space now: it asked to leave, its guest session is over, or the space's policy wants contact it has not had. It can still read. | Follow the space's policy; a guest asks for a new session. | After the condition ends |
| `decrypt` | An AEAD or a wrap did not open under the key tried. From `Device::open`: the unlock key is not the device's, or its sealed keys are damaged. | From `Device::open`, check the unlock key the application passes; otherwise report it if it persists. | No |

## Codes of the browser package alone

The browser package raises a few codes that no `frasil::Error` has:

| Code | What happened | What to do | Retry helps |
| --- | --- | --- | --- |
| `disposed` | An object was used after `free()`. | Keep the object until you are done with it, or get it again. | With a new object |
| `panicked` | The WebAssembly module stopped. | Reload the page; report the message if it happens again. | After a reload |
| `cancelled` (no class) | A call the application asked to stop. Nothing was changed. | Call again. | Yes |
| `index` | The local index failed in a way that is not the device's: a query or a schema. | Check the query or the schema; the index rebuilds from the device's replicas. | After the fix |
| `unknown` | A failure this version of the package cannot name. | Update the package, or report the failure. | No |

## What the message is for

The message says what happened, with details such as the peer's own words
or the store's. It is for a person, or a log. Do not search it: a test that
reads `message` breaks when the words improve, and some words come from
libraries Frasil uses.
