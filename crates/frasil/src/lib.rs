//! Frasil for applications: devices that share spaces of documents, tables
//! and files, end to end encrypted, online and offline.
//!
//! This is the crate an application depends on. A [`Device`] keeps its
//! records in a [`Storage`], holds [`Space`]s, and connects to always-on
//! [`Peer`]s by URL. A space holds streams: a Loro [`Document`], a set of
//! [`Records`] tables, or [`Blobs`]. A device admits another device by an
//! [`Invitation`], whose person enters it, and both persons compare a
//! six-digit code. Everything the protocol needs besides runs by itself:
//! sync, durability at peers, and the heals and cascades that keep keys
//! current.
//!
//! Retained erasures are retried by upkeep and on demand with
//! [`Device::retry_erasure`]. After checking a late answer without space
//! keys, the device requests a welcome from the saved administrators before
//! fetching the space and judging the checkpoint.
//!
//! # Quick start
//!
//! Two devices share a note through a peer. Here the peer runs on loopback;
//! an application names its peer's URL.
//!
//! ```no_run
//! # #[cfg(all(feature = "server", feature = "iroh", feature = "adapter-loro"))]
//! use frasil::{Device, Level, Options, Storage};
//!
//! # #[cfg(all(feature = "server", feature = "iroh", feature = "adapter-loro"))]
//! # async fn run(peer_url: &str) -> frasil::Result<()> {
//! // Each device seals its keys under an unlock key from the platform's
//! // keychain.
//! let alice = Device::open_with(Storage::Memory, &[1; 32], Options::new().loopback()).await?;
//! let bob = Device::open_with(Storage::Memory, &[2; 32], Options::new().loopback()).await?;
//!
//! // Alice creates a space, and keeps it at the peer.
//! let space = alice.create_space().await?;
//! alice.connect(peer_url).await?;
//!
//! // Alice invites Bob's device. Bob enters the invitation's text, and
//! // both persons confirm that their screens show the same code.
//! let invitation = space
//!     .invite(Level::Write, "Alice's laptop", |code, newcomer| async move {
//!         println!("Alice: is {code} on {newcomer}'s screen?");
//!         true
//!     })
//!     .await?;
//! let bobs_space = bob
//!     .join(invitation.text(), "Bob's phone", |code, host| async move {
//!         println!("Bob: is {code} on {host}'s screen?");
//!         true
//!     })
//!     .await?;
//! invitation.admitted().await?;
//! bob.connect(peer_url).await?;
//!
//! // Alice writes a note; Bob opens it once it has arrived, and edits it
//! // too. The edits merge.
//! let note = space.create_document()?;
//! note.edit(|doc| doc.get_text("body").insert(0, "Hello")).await?;
//! let bobs_note = bobs_space
//!     .document_when_available(note.id(), std::time::Duration::from_secs(30))
//!     .await?;
//! bobs_note
//!     .edit(|doc| doc.get_text("body").insert(0, "Bob: "))
//!     .await?;
//! # Ok(())
//! # }
//! ```
//!
//! `examples/shared_note.rs` runs this whole against a peer on loopback;
//! its documentation says how to run `frasil-relay` beside it.
//!
//! An already authenticated direct member can receive administrator access
//! to many spaces with `Device::admit_spaces_via_peer`; the recipient uses
//! `Device::receive_spaces_via_peer`. Each space has its own authority check
//! and progress report, and failed delivery can be retried after reconnecting.
//! Each new grant records `via` = `none`; the device's original `via`, such
//! as `code`, stays on its grant in the known space.
//! `Space::admit_member` admits a direct device member of another space this
//! device holds, with no code and no peer: the welcome goes over the member
//! connection the two devices hold for that space.
//!
//! # What a device does by itself
//!
//! - **Sync.** Each peer connection syncs every space the device holds,
//!   both ways and live; so does the member connection admission opens.
//! - **Durability.** A peer acknowledges what it keeps; until then a change
//!   is offered again. A change a peer refuses `busy` or `rate_limited`,
//!   which says only that it did not keep it then, is sent again on the same
//!   connection after a random wait of up to a second, the bound doubling at
//!   each further refusal to 30 seconds.
//!   [`Space::is_durable`] says whether it has, and
//!   [`Space::pending_authored_changes`] counts the authored events still
//!   waiting, and [`Event::PendingChanges`] reports observed count changes.
//!   [`Space::flush`] waits until it has, such as before a device that
//!   changed who administers goes offline; [`Space::wait_durable`] returns
//!   as soon as it has, or at its deadline.
//! - **Caught up.** Each side of a sync lists what it holds (units.md,
//!   3.14 "The exchange"). [`Space::sync_status`] says whether the device
//!   holds everything its connected peers and members listed, and names
//!   them; [`Space::wait_caught_up`] waits until it does,
//!   [`Space::observe_sync`] observes it, and [`Event::SyncChanged`]
//!   reports each change of the state. It covers events, not file bytes,
//!   nor an index.
//! - **Welcomes.** A grant of a person sends each of its devices a
//!   welcome, over a member connection and in its device mailbox at the
//!   granting device's peers; a device collects its mailbox there and keeps
//!   a space once the space's roster admits it
//!   ([`Device::receive_welcomes_via_peer`] does so on request). Opened
//!   with [`WelcomePolicy::HoldUnrequested`], it holds a space nobody asked
//!   for until the application accepts, ignores or declines it
//!   ([`Device::held_welcomes`]); declining asks, by ordinary leave
//!   requests that need no connection to sign, to be removed
//!   ([`Device::decline_welcome`], [`Device::declines`]), and tells the
//!   person's other devices through the personal space, which forget the
//!   space they held ([`Event::WelcomeDeclinedElsewhere`]).
//! - **Delayed deliveries.** A welcome, a leave request or a person's list
//!   that a peer answers `busy` or `rate_limited`, or that cannot reach the
//!   peer, is kept at rest and sent again by the device, with a growing
//!   wait, for up to 30 days; `Event::Delayed`, `Event::Delivered` and
//!   `Event::Undelivered` report it, and a batch admission whose welcome
//!   waits gives [`Error::Delayed`] with its grant made.
//! - **Reconnecting.** A device keeps where it reached each member of a
//!   space, and dials those members again when it opens again, with no
//!   peer and no internet. While it stays open, a member connection that
//!   drops is dialed again by itself, after a random wait under a bound
//!   that starts at 10 seconds and doubles to 5 minutes while the member
//!   does not answer. With [`Options::local_discovery`], members on one
//!   local network also find each other, such as two members that a
//!   third admitted.
//! - **Member addresses.** Members tell each other where the space's other
//!   members are, so a device without local discovery, such as an iPad
//!   without the multicast entitlement or one on a network that blocks
//!   multicast, still reaches every member that a member it reaches knows
//!   of, and keeps where they are for when it opens again.
//! - **Upkeep.** Heals and cascades (keys.md) run in the background, after
//!   the delay the protocol gives each device, so that a removed member
//!   reads nothing new. So do top-ups (admission.md): a member admitted
//!   "from now on" receives the body keys of changes made beside its
//!   admission, such as a claim of another invite link or an edit, and
//!   reads what follows them. A member whose admission merged with a
//!   concurrent key change receives the merged key (keys.md, "Deliveries").
//!   Every member receives, the same way, the body key of a removal or a
//!   lowering that a checkpoint left late, or that is void, since no
//!   delivery reaches the key it is sealed under (roster.md, 3.9).
//!
//! # Reading, following and caching
//!
//! A replica is the truth for every space the device holds; changes from
//! others arrive whenever a connection brings them. To show that data and
//! keep it current:
//!
//! - **Change feeds** say what changed and where ([`Origin`]):
//!   [`Space::changes`] for one space, [`Records::changes`] for the rows a
//!   write touched ([`RecordChange`]), [`Blobs::changes`] for blobs added,
//!   removed, arrived, evicted or withdrawn ([`BlobChange`]), and
//!   [`Drive::changes`](crate::Drive::changes) for a drive's entries.
//! - **Observed reads** ([`Observed`]) run a read again after a change,
//!   take changes that arrive together in one read, and tell observers
//!   only when the result differs: [`Space::observe`] for any read, and
//!   prebuilt ones such as [`Records::observe_rows`], shared by every
//!   observer of the same thing. Data that has not arrived yet is
//!   [`Status::Loading`], not an error.
//! - **Waits** return data once it arrives: [`Space::document_when_available`]
//!   and its records and blobs equivalents, [`Blobs::get_when_available`];
//!   [`Blobs::status`] says where a blob's bytes stand.
//! - **Blobs are fetched when read.** A device knows every blob of the
//!   streams it holds and fetches one when it is read. A blob on a device
//!   is kept, cached or absent ([`BlobState`], from [`Blobs::local`]): a
//!   read leaves what it fetched in a cache whose budget
//!   [`Options::blob_cache`] sets, 256 MiB by default, and the device
//!   evicts the blob read longest ago when the budget is full. Each read
//!   takes a [`Read`], which keeps the blob, stores nothing of it, or
//!   fetches nothing. [`Blobs::open_reader`] gives a [`BlobReader`], which
//!   reads any range of a blob that is not all here and fetches only the
//!   chunks it needs, as a media player does; [`BlobReader::verified`]
//!   says whether the checks that need the whole blob have run
//!   ([`Verified`]). [`Blobs::keep`] fetches and keeps a
//!   blob without reading it, [`Blobs::drop_local`] makes one absent, and
//!   [`Options::keep_all_blobs`] makes a device hold every blob, for use
//!   with no connection.
//! - **Blobs for a cache.** A [`BlobId`] names immutable bytes, a new
//!   version being a new blob, so it is a safe permanent key for an
//!   application's cache of opened bytes. [`Blobs::get_stream`] opens a blob
//!   chunk by chunk, and [`Blobs::get_range`] only the chunks a range needs,
//!   every check of the object format still running.
//! - **Pages of rows**: [`Records::rows_range`], [`Records::rows_with_prefix`].
//! - **Receipts** follow one write to its acknowledgement by a peer:
//!   [`Records::write_with_receipt`], [`Receipt::durable`].
//!
//! # Recovery
//!
//! A person who loses every device returns with a recovery sheet or a
//! passkey. [`Device::create_recovery_sheet`] adds a recovery key to the
//! device's person and returns the [`RecoverySheet`] to print once;
//! [`Device::add_passkey`] adds a passkey through the application's
//! [`Passkey`]. On a new device, [`Device::recover`] or
//! [`Device::recover_with_passkey`] fetches the personal space from a peer,
//! signs the device into the person's list, and reaches each space that
//! grants the person. [`Device::recovery`] says whether a sheet, a passkey
//! or an agent exists, and [`Device::devices`] lists the person's devices,
//! both from the person's signed device list. Recovery keeps the resealed keys through [KeepKeys],
//! including IndexedDB's automatic keeper, and reports storage failures.
//! Native hosts can supply a [DeviceBoundSlot] backed by a device-only
//! Keychain or Keystore item for continuity across store restores.
//!
//! # Writing straight after opening
//!
//! A device opened as restored, as a directory store is at every open in
//! its default restore mode, signs in a space only once it has synced that
//! space, so that it never signs from an older copy of its own chain
//! (at-rest.md, 3.6 "After a restore"). Until then a write there fails
//! with [`Error::SyncBeforeWriting`]. [`Space::is_write_ready`] says
//! whether it may write now, [`Space::wait_write_ready`] waits until it
//! may, [`Space::observe_write_ready`] observes it, and
//! [`Event::WriteReady`] reports each space as it becomes writable.
//!
//! A restore is one of the waits these follow: each is `false`, or waits,
//! while every edit fails for a reason that ends by itself, as while the
//! device cannot open a space it just joined, because its keys or a
//! member's snapshot have not arrived, or while the space owes a rotation
//! for a member it lost. [`Space::write_state`] names the reason, and the
//! refusals that waiting does not change, as a read-only level.
//!
//! A partial device keeps at rest the units it only witnessed that its
//! space events rest on. After a restart, any device may hold a space event
//! of an author that administered that it cannot place yet, which may be
//! one it had placed. Until a sync with a peer, or a member that holds its
//! parents, places it, the device reads and writes in its documents, and
//! [`Space::is_write_ready`] stays `true`, but what changes members or
//! keys there, or in a space whose keys reach that space's members, fails
//! with [`Error::SyncBeforeWriting`] (units.md, 3.15 Partial replicas,
//! "Keeping what it placed"). An event that hands this device the key of
//! its own rotation, which the device does not hold, does not count while
//! no event the device signed itself is pending: it never placed that
//! event, and it holds the device back only as an event it cannot judge
//! yet does, below.
//!
//! Any device may also hold an administrator's space event that it cannot
//! judge yet, such as one after a checkpoint whose record object has not
//! arrived, or one whose parents have not. It hands out no keys there, nor
//! in a space whose keys reach that space's members, until the event is
//! judged, for a bounded time: 60 seconds at most per administrator, and
//! per space 180 for those that administer and 60 for those that no longer
//! do, coming back a second for every ten that pass with none waiting, so
//! that the administrators of a space, present and past, together hold it
//! back for two seconds in eleven at most over a long time. A call that would
//! hand out keys fails with [`Error::SyncBeforeWriting`], after a wait of a
//! few seconds for what is missing when it comes through [`Space`]. Its
//! upkeep tries what it refused again in its next round, a person's new
//! device or list member is reached there by upkeep, and a welcome request
//! waits in the mailbox (roster.md, 3.18 Handing out keys while an event
//! waits).
//!
//! # Held objects
//!
//! An application that keeps files of its own, and reads them through
//! paths, can hold a space's blobs itself in place of a sealed second copy
//! (at-rest.md, "Held objects"): it gives an [`ObjectProvider`] with
//! [`Options::object_provider`], or per space with
//! [`Space::hold_objects`], and puts files with [`Blobs::put_from`], gets
//! them in place with [`Blobs::materialise`], and lets go of one with
//! [`Blobs::release`]. Frasil keeps each held blob's header and a record of
//! the file's token, size and change stamp, and seals the chunks again from
//! the file when it serves them, so peers and other members see no
//! difference. A held blob whose file changed is withdrawn, which
//! [`Event::ObjectWithdrawn`] reports, and stays fetchable from the others.
//! When no other holds it, as for a file saved over before any peer took
//! it, its bytes are lost: the unit that names it still reaches peers, and
//! nothing after it waits.
//! The policy is this device's alone, never synced and never stored. A
//! device fetches only the files it asks for, with [`Blobs::materialise`] or
//! a read, and shows the rest as it likes; with [`Options::keep_all_blobs`]
//! it fetches each as a file. Such a space has no cache: [`Blobs::keep`] is
//! `materialise` there and [`Blobs::drop_local`] is `release`.
//!
//! # Live channels
//!
//! With the `ephemeral` feature, which is on by default, `Space::channel`
//! gives a named live channel: what it carries is never stored, and
//! reaches the members connected now, directly or through an always-on
//! peer that relays the channel. A channel has messages, fire and forget (`send`, `send_to`,
//! `subscribe`), and one value per device, kept current (`set`, `clear`,
//! `values`, `watch`), as JSON of its type; `Space::raw_channel` carries
//! bytes. `Document::channel` narrows a channel to one document, and
//! `Channel::scoped` to any stream.
//!
//! ```no_run
//! # #[cfg(all(feature = "ephemeral", feature = "adapter-loro"))]
//! # async fn run(board: frasil::Document) -> frasil::Result<()> {
//! #[derive(serde::Serialize, serde::Deserialize)]
//! struct Cursor {
//!     x: f32,
//!     y: f32,
//! }
//!
//! let cursors = board.channel::<Cursor>("cursor")?;
//! // On every pointer move: at most 30 frames a second leave, the latest
//! // value winning.
//! cursors.set(&Cursor { x: 120.0, y: 48.0 }).await?;
//! // The other devices' cursors, again after each change.
//! let mut watch = cursors.watch();
//! while let Some(others) = watch.next().await {
//!     for cursor in others {
//!         println!("{}: {}, {}", cursor.from.device, cursor.data.x, cursor.data.y);
//!     }
//! }
//! # Ok(())
//! # }
//! ```
//!
//! A value stays set until `clear`, also once its handle is dropped, and
//! is sent again every 15 seconds, so that a lost frame is repaired.
//! Another device's value goes when it is cleared, when the connection
//! that carried it closes (17 seconds later while another path may still
//! carry its sender), and when it has not been heard for 75 seconds. A
//! device that connects again holds it again at once from the frame an
//! always-on peer kept, as old as that frame. Data
//! holds at most 16,384 bytes, and a device keeps at most 31 values in a
//! space. A message to some devices only (`send_to`) is no secret among
//! members: every member's device can open it. An always-on peer relays
//! a channel only while its `ephemeral` extension is on, and no call
//! reports one that does not.
//!
//! `Space::presence` gives who is here: the channel named `presence`,
//! where a device enters with a value of the application's type and
//! leaves (`enter`, `leave`), and every other device lists the devices
//! that are here (`list`, `watch`), never itself. `Document::presence`
//! narrows it to one document. A device is here while it has entered, is
//! a member, and its value is still shown by the rules above.
//!
//! ```no_run
//! # #[cfg(all(feature = "ephemeral", feature = "adapter-loro"))]
//! # async fn run(note: frasil::Document) -> frasil::Result<()> {
//! let here = note.presence::<String>();
//! here.enter(&"Ada".to_owned()).await?;
//! let mut watch = here.watch();
//! while let Some(others) = watch.next().await {
//!     let names: Vec<&str> = others.iter().map(|entry| entry.data.as_str()).collect();
//!     println!("also here: {}", names.join(", "));
//! }
//! here.leave().await?;
//! # Ok(())
//! # }
//! ```
//!
//! # Errors
//!
//! Every fallible call returns an [`Error`]. Its message says what
//! happened; [`Error::what_to_do`] says what to do about it, and the
//! alternate form, `{error:#}`, shows both. A program branches on the
//! variant or on [`Error::code`], a stable name that the browser package
//! gives too, and never on the message, whose words may change.
//!
//! # Features
//!
//! - `sqlite` (default): [`Storage::Directory`], a SQLite store.
//! - `server` (default): connecting to peers by URL over WebSocket.
//! - `iroh` (default): admission by invitation and member connections.
//! - `adapter-loro`, `adapter-records`, `adapter-blobs` (default): the
//!   stream kinds. They need no binding: a device built with only these
//!   runs live and lent documents on its own tasks, natively and on wasm32.
//! - `server-socket`: for bindings.
//! - `ephemeral` (default): live channels (`Space::channel`,
//!   `Space::raw_channel`), presence (`Space::presence`), and the space's
//!   ephemeral channel (`Space::ephemeral`).
//! - `index`, `index-diesel`, `index-vendored-openssl`: `frasil::index`, a typed
//!   local SQLite cache over many spaces' Records tables.
//! - `ext-invite-links` (default): invite links.
//! - `ext-recovery-agent`: the recovery agent (`Device::name_agent`,
//!   `Space::agent_policy`, `Device::veto`).
//! - `ext-restricted-spaces`: `Space::create_restricted`, a private part of
//!   a space that only its members reach, and `Document::move_to` into it.
//!
//! - `ext-drive` (default): [`Drive`], folders, files and documents of a
//!   space in one Loro document, which every application reads and writes
//!   alike.
//! - `ext-guests`: guests, admitted for a session, and the space policies
//!   that stop an uninformed writer. A guest leaves by a leave request, as
//!   every member that does not administer does in every build.
//! - `ext-next-endpoints`: each device tells the members it is connected
//!   to the member endpoint key it takes next, so members with no peer,
//!   such as a host and its guest, meet again after both rotate.
//! - `ext-unhosted-spaces`: `Device::create_unhosted_space`, a space that
//!   no always-on peer ever hosts: its members' devices sync it over member
//!   connections and show it to no peer, and what needs a peer returns
//!   `Error::Unhosted` at once (`docs/unhosted-spaces.md`).
//! - `ext-deposit-tokens` (with `ext-libraries`): the device draws
//!   anonymous deposit tokens ahead of need at each peer where it holds a
//!   grant (`Device::give_deposit_grant`) or writes a space the peer
//!   hosts, keeps them sealed at rest, and pays with one for each deposit
//!   in a device mailbox there, so that a stranger filling the peer's
//!   anonymous mailbox room delays none of them (`docs/deposit-tokens.md`).
//! - `partial-replicas`: `Options::partial`, a device that holds in each
//!   space only the documents, tables and blobs it opens, beside the
//!   space's members and keys.
//!
//! # Lower levels
//!
//! [`advanced`] exposes the engine underneath, one call per procedure of
//! the specification, for tools, tests and bindings. It is less stable than
//! this root. The `frasil-*` protocol crates it is built from are internal
//! building blocks.

// On wasm32 the store's futures are not `Send` (a browser's storage
// answers through JavaScript promises), so neither is the device's shared
// state; a browser runs the client on one thread.
#![cfg_attr(target_arch = "wasm32", allow(clippy::arc_with_non_send_sync))]

mod adapters;
#[cfg(all(test, feature = "server-socket"))]
mod administration_tests;
#[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
mod admitting;
#[cfg(test)]
mod announce_tests;
mod at_rest;
#[cfg(all(test, feature = "adapter-loro"))]
mod base_release_tests;
#[cfg(all(test, feature = "adapter-loro"))]
mod base_stub_tests;
#[cfg(all(test, feature = "adapter-loro"))]
mod behind_base_tests;
#[cfg(all(test, feature = "adapter-loro"))]
mod beside_checkpoint_tests;
#[cfg(all(feature = "browser", target_arch = "wasm32", target_os = "unknown"))]
pub mod browser;
mod checkpoints;
mod client;
#[cfg(all(test, feature = "adapter-loro"))]
mod collected_trust_tests;
mod compaction;
#[cfg(all(test, feature = "adapter-loro"))]
mod concurrent_cut_tests;
#[cfg(all(test, feature = "ext-invite-links"))]
mod crossed_key_changes_tests;
mod declined_elsewhere;
#[cfg(test)]
mod declined_elsewhere_tests;
mod declines;
#[cfg(test)]
mod declines_tests;
#[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
mod deposits;
mod device;
#[cfg(feature = "adapter-loro")]
mod documents;
#[cfg(feature = "ephemeral")]
mod ephemeral;
#[cfg(all(test, feature = "ephemeral", feature = "iroh"))]
mod ephemeral_targets_tests;
mod erasing;
mod error;
#[cfg(all(test, feature = "adapter-loro"))]
mod feature_statement_tests;
mod fetch;
#[cfg(all(test, feature = "adapter-loro"))]
mod forged_half_tests;
#[cfg(all(test, feature = "adapter-loro"))]
mod forgot_twice_tests;
mod forgotten;
mod frozen;
#[cfg(all(test, feature = "adapter-loro"))]
mod given_cuts_tests;
#[cfg(all(test, feature = "adapter-loro"))]
mod grant_collapse_tests;
#[cfg(test)]
mod grant_refusal_tests;
mod granted;
#[cfg(all(test, feature = "adapter-loro"))]
mod granted_again_tests;
#[cfg(all(test, feature = "adapter-loro"))]
mod granted_copy_tests;
#[cfg(all(test, feature = "adapter-loro"))]
mod granted_return_tests;
#[cfg(feature = "ext-guests")]
mod guests;
mod healing;
mod held;
#[cfg(all(test, feature = "adapter-loro"))]
mod held_after_checkpoint_tests;
#[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
mod hints;
#[cfg(any(feature = "adapter-loro", feature = "adapter-records"))]
mod history;
#[cfg(all(test, feature = "adapter-loro"))]
mod history_after_checkpoint_tests;
mod holding;
#[cfg(all(test, feature = "iroh", feature = "adapter-loro"))]
mod holding_member_tests;
#[cfg(all(
    test,
    any(feature = "server", feature = "iroh", feature = "server-socket")
))]
mod holding_tests;
#[cfg(feature = "index")]
pub mod index;
mod intake;
#[cfg(feature = "ext-invite-links")]
mod invite_links;
#[cfg(all(test, feature = "partial-replicas", feature = "adapter-loro"))]
mod keeping_placed_tests;
mod key_sets;
mod known_members;
#[cfg(all(test, feature = "adapter-loro", feature = "ext-restricted-spaces"))]
mod late_copies_tests;
mod later_version;
#[cfg(test)]
mod later_version_tests;
mod leave_done;
#[cfg(test)]
mod leave_done_tests;
#[cfg(test)]
mod leave_request_tests;
mod leave_requests;
mod links;
#[cfg(all(test, feature = "adapter-loro"))]
mod list_copy_before_rotation_tests;
mod lists;
mod maintenance;
#[cfg(all(test, feature = "iroh"))]
mod mark_route_tests;
#[cfg(feature = "iroh")]
mod member;
#[cfg(all(test, feature = "iroh", feature = "adapter-loro"))]
mod member_ack_tests;
#[cfg(all(test, feature = "iroh"))]
mod member_close_tests;
#[cfg(all(test, feature = "iroh"))]
mod member_forget_tests;
#[cfg(all(test, feature = "iroh", feature = "ext-unhosted-spaces"))]
mod member_leave_tests;
#[cfg(all(test, feature = "adapter-loro"))]
mod mutual_grant_tests;
#[cfg(all(test, feature = "adapter-loro"))]
mod named_units_tests;
#[cfg(feature = "ext-next-endpoints")]
mod next_endpoints;
#[cfg(feature = "iroh")]
mod node;
mod object_source;
#[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
mod object_upload;
mod objects;
mod outbox;
#[cfg(all(test, feature = "adapter-loro"))]
mod own_checkpoint_tests;
#[cfg(feature = "iroh")]
mod pairing;
mod parallel;
#[cfg(all(test, feature = "adapter-loro"))]
mod passed_on_stub_tests;
#[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
mod peer;
#[cfg(all(test, feature = "server-socket"))]
mod peer_redial_tests;
#[cfg(all(test, feature = "server-socket", feature = "ext-unhosted-spaces"))]
mod peer_unhosted_tests;
#[cfg(test)]
mod person_devices_tests;
mod persons;
mod platform;
#[cfg(test)]
mod presentation_tests;
mod public_keys;
#[cfg(all(test, feature = "adapter-loro"))]
mod reached_snapshot_tests;
mod reading;
#[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
mod readmission;
mod received;
#[cfg(all(test, feature = "adapter-loro"))]
mod record_member_tests;
#[cfg(all(test, feature = "adapter-loro"))]
mod record_slots_tests;
mod recovery;
#[cfg(feature = "ext-recovery-agent")]
mod recovery_agent;
#[cfg(all(test, feature = "adapter-loro"))]
mod refused_space_event_tests;
#[cfg(all(test, feature = "adapter-loro"))]
mod refused_wrap_tests;
mod release;
mod replica;
#[cfg(test)]
mod residue_tests;
#[cfg(test)]
mod resolution_cost;
#[cfg(feature = "ext-restricted-spaces")]
mod restricted;
mod retention;
#[cfg(all(test, feature = "adapter-loro"))]
mod revoked_under_checkpoint_tests;
#[cfg(test)]
mod roster_cost;
#[cfg(all(test, feature = "adapter-loro"))]
mod sealed_state_tests;
#[cfg(all(test, feature = "adapter-loro"))]
mod settle_passes_tests;
mod skeleton;
#[cfg(all(test, feature = "adapter-loro"))]
mod snapshot_choice_tests;
mod snapshots;
#[cfg(feature = "space-files")]
mod space_file;
#[cfg(all(test, feature = "adapter-loro"))]
mod statement_after_checkpoint_tests;
mod statements;
#[cfg(all(test, feature = "adapter-loro"))]
mod stub_intake_tests;
#[cfg(all(test, feature = "adapter-loro"))]
mod stub_parent_tests;
mod sync;
mod sync_state;
#[cfg(all(test, any(feature = "server-socket", feature = "iroh")))]
mod sync_state_tests;
mod tasks;
#[cfg(feature = "adapter-loro")]
pub(crate) mod text;
mod top_ups;
#[cfg(all(test, feature = "adapter-loro"))]
mod top_ups_after_checkpoint_tests;
#[cfg(all(
    test,
    feature = "adapter-loro",
    any(feature = "server", feature = "iroh", feature = "server-socket")
))]
mod unacknowledged_cut_tests;
#[cfg(all(test, feature = "ext-unhosted-spaces", feature = "adapter-blobs"))]
mod unhosted_tests;
mod unjudged;
#[cfg(all(test, feature = "adapter-loro"))]
mod unjudged_named_tests;
#[cfg(all(test, feature = "adapter-loro"))]
mod unjudged_response_tests;
#[cfg(all(test, feature = "adapter-loro"))]
mod update_state_tests;
#[cfg(all(test, feature = "adapter-loro"))]
mod void_checkpoint_tests;
#[cfg(all(test, feature = "adapter-loro"))]
mod void_snapshot_tests;
#[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
mod welcomes;
#[cfg(all(test, feature = "adapter-loro"))]
mod with_history_keys_tests;
mod write_state;
#[cfg(test)]
mod write_state_tests;
mod writer;

pub mod advanced;
pub mod refusal;

/// The drive extension's format (ext-drive.md) over a plain Loro document,
/// for an application that keeps its own copy of a drive document and syncs
/// it through [`Live`](crate::Live): read the tree, and apply each change
/// with its checks, then commit the document's new operations. [`Drive`]
/// does the same on a space's document directly.
#[cfg(feature = "ext-drive")]
pub mod drive_format {
    pub use frasil_drive::write::{self, NewEntry, NewKind, NewVersion};
    pub use frasil_drive::{
        DOCUMENT, DOCUMENT_KIND, ENTRIES, Entry, Error, FILE, FOLDER, KIND, Kind, PURGED, Shown,
        Tree, Version, numbered, shown_names, values,
    };
}

pub use checkpoints::{CheckpointPolicy, PROPOSE_AT_FRAME_BYTES, PROPOSE_AT_ROSTER_EVENTS};
#[cfg(feature = "adapter-blobs")]
pub use client::BlobInfo;
#[cfg(all(
    feature = "ext-deposit-tokens",
    any(feature = "server", feature = "iroh", feature = "server-socket")
))]
pub use client::DepositTokens;
#[cfg(feature = "iroh")]
pub use client::DeviceInvitation;
#[cfg(feature = "adapter-loro")]
pub use client::Document;
#[cfg(feature = "ext-guests")]
pub use client::Guest;
#[cfg(feature = "iroh")]
pub use client::Invitation;
#[cfg(feature = "iroh")]
pub use client::InvitationCanceller;
/// Durable storage for resealed device keys, configured with [Options::keep_keys].
pub use client::KeepKeys;
pub use client::PersonId;
/// Undo for a lent document (decision: a client toolkit).
#[cfg(all(feature = "adapter-loro", not(target_arch = "wasm32")))]
pub use client::Undo;
#[cfg(feature = "ext-recovery-agent")]
pub use client::{AgentKeys, AgentPolicy, NamedAgent};
pub use client::{
    Arrival, Arrivals, BlobId, DeclineState, Device, Event, Events, HeldWelcome, KeySetConflict,
    Member, MemberId, MemberKind, Observation, Observed, Options, Origin, PeerChange, Receipt,
    Space, SpaceChange, SpaceChanges, SpaceId, Status, Storage, StreamId, StreamInfo, StreamKind,
    SyncSource, SyncSourceStatus, SyncState, SyncStatus, UnitId, VersionId, WelcomeDecline,
};
#[cfg(feature = "adapter-blobs")]
pub use client::{Availability, BlobStatus};
pub use client::{
    BackdatedCheckpoint, ChangeId, CheckpointId, CheckpointStatus, CheckpointWork,
    ContestedCheckpoint, LateChange, LateChangeKind, ListCheckpointStatus, ListCheckpointWork,
    PendingCheckpoint, PendingListCheckpoint,
};
#[cfg(feature = "adapter-blobs")]
pub use client::{Blob, Blobs, PutVersion};
#[cfg(feature = "adapter-blobs")]
pub use client::{
    BlobCacheUsage, BlobLocal, BlobReader, BlobState, MAX_READ_AHEAD, READ_AHEAD, Read, Verified,
};
#[cfg(feature = "adapter-blobs")]
pub use client::{BlobChange, BlobChanges};
#[cfg(feature = "adapter-loro")]
pub use client::{Changes, Live, OnLimit, SetText};
#[cfg(feature = "ephemeral")]
pub use client::{Channel, ChannelValue, Message, Messages, Presence, RawChannel, Sender, Values};
#[cfg(feature = "ext-app-requests")]
pub use client::{DeviceLists, NonceStore, RequestVerifier, SignedHeaders, VerifiedRequest};
#[cfg(feature = "ext-drive")]
pub use client::{
    Drive, DriveBatch, DriveChange, DriveChanges, DriveEntry, DriveFile, EntryId, EntryKind,
    FileVersion,
};
#[cfg(feature = "ephemeral")]
pub use client::{Ephemeral, EphemeralStream};
#[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
pub use client::{Joined, Joining, JoiningPerson, Peer, PeerStatus, SpaceAdmission};
/// One document: a Loro document lent to the application, edited directly
/// (decision: one document).
#[cfg(all(feature = "adapter-loro", not(target_arch = "wasm32")))]
pub use client::{LENT_PENDING_LIMIT, LENT_RETRY_LIMIT, LENT_WINDOW, Lent};
#[cfg(feature = "adapter-records")]
pub use client::{LastChange, Records, Row, RowWithMetadata, Transaction};
/// Undo for tables, and named versions (decision: a client toolkit).
#[cfg(feature = "adapter-records")]
pub use client::{Marked, RecordsUndo, Version};
pub use client::{Passkey, PasskeyAssertion, PasskeyFuture, PrfOutput, RecoverySheet};
pub use client::{PersonDevice, Recovery};
#[cfg(feature = "adapter-records")]
pub use client::{RecordChange, RecordChanges};
/// Review (decision: a client toolkit): a suggestion read against its
/// base.
#[cfg(any(feature = "adapter-loro", feature = "adapter-records"))]
pub use client::{Review, ReviewChange, TextStep};
#[cfg(feature = "space-files")]
pub use client::{SpaceFile, SpaceFileFormat};
#[cfg(any(feature = "adapter-loro", feature = "adapter-records"))]
pub use client::{Suggestion, SuggestionId};
pub use declines::MAX_DECLINES;
#[cfg(feature = "adapter-loro")]
pub use documents::{TextOutcome, TextWritten};
pub use error::{Error, PeerRefusal, Result};
pub use frasil_base::cbor::Value;
/// A device ID, which a [`NonceStore`] keys nonces by: the hash of a
/// device's Ed25519 key and the commitment to its other keys (crypto.md,
/// "A device's keys"). [`MemberId`] holds the same 32 bytes.
#[cfg(feature = "ext-app-requests")]
pub use frasil_crypto::device::DeviceId;
/// A library ticket handed to a person as a link (ext-libraries.md): the
/// origin of the peer to connect to, and the ticket's bytes for
/// `Options::library_ticket`, `Device::set_library_ticket` or
/// `Space::attach_library`, or, for a deposit grant,
/// `Device::give_deposit_grant`.
#[cfg(feature = "ext-libraries")]
pub use frasil_libraries::link::TicketLink;
pub use frasil_space::{HistoryMode, Level, Via};
/// A boxed asynchronous adapter result; Send on native targets.
pub use frasil_store::BoxFuture;
/// A durable continuity mark excluded from backups, for [Options::device_bound].
pub use frasil_store::DeviceBoundSlot;
/// A storage or device-bound slot backend failure.
pub use frasil_store::StoreError;
/// The most conflicts a device keeps of one device's key-set statements
/// ([`Device::key_set_conflicts`]).
pub use frasil_store::tables::MAX_KEY_SET_CONFLICTS;
pub use held::{ObjectPolicy, ObjectProvider, ObjectReader, ObjectStat, ObjectWriter};
/// History: who changed what, when, for documents and tables.
#[cfg(any(feature = "adapter-loro", feature = "adapter-records"))]
pub use history::{Author, Change, Detail, Effect, Kind, RowChange, Standing};
#[cfg(feature = "adapter-loro")]
pub use history::{DocumentChange, Span};
#[cfg(feature = "adapter-records")]
pub use history::{Replay, Tables};
pub use holding::{MAX_HELD, WelcomeHold, WelcomePolicy};
/// Who claims an invite link: a device, or the person of the device that
/// opens it.
#[cfg(feature = "ext-invite-links")]
pub use invite_links::Claimant;
pub use later_version::{DeviceFeatures, UpdateNeed, UpdateState};
#[cfg(feature = "adapter-loro")]
pub use text::{LineEnding, TextStyle};
pub use write_state::{WriteRefusal, WriteState, WriteWait};
/// Space files (ext-space-files.md): what [`SpaceFile`] exports, imports
/// and reads.
#[cfg(feature = "space-files")]
pub mod space_files {
    pub use crate::client::space_file::{Export, Objects, Opened, WayIn, dynamic};
    #[cfg(feature = "ext-invite-links")]
    pub use crate::client::space_file::{Invitation, Invited};
    pub use crate::space_file::Road;
    pub use frasil_space_file::file::Sniffed;
    pub use frasil_space_file::record::{History, Manifest, Section};
}
/// The Loro library, whose documents [`Document`] edits.
#[cfg(feature = "adapter-loro")]
pub use loro;
