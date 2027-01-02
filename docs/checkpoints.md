# Checkpoints

Every change of who belongs to a space, and of what each member may do, is
an event in the space's log, and a device judges each new event against the
history before it. Without anything else, that history only grows: a
newcomer would fetch and check every membership change since the space was
made. A **checkpoint** fixes the membership at one point of the log. Its
record says who the members are and what each may do there. Once every
administrator has written something after it, it takes effect: nothing
before it changes any verdict again, and every member may forget what came
before it, and a newcomer may start from it. A person's device list has checkpoints of its
own, which work the same way for the person's devices. See
[roster.md](spec/roster.md), "Checkpoints", and
[identity.md](spec/identity.md), "List checkpoints". For the design rationale,
read [Checkpoints: design](design/checkpoints.md).

## It happens by itself

An application does not need to call anything. By default:

- an administrator's device proposes a checkpoint once the space has 1,024
  membership changes, or 4 MiB of frame events, since the last one in
  effect. The most senior administrator proposes first; the others wait
  their turn, so that one checkpoint is proposed rather than several;
- every other administrator's device votes for it by writing anything
  after it, and writes an empty event when it has nothing else to write;
- each device keeps the whole history: it forgets what came before a
  checkpoint in effect only when the application turns forgetting on
  ([The policy](#the-policy));
- once the checkpoint is in effect, a device with forgetting on forgets
  what came before it, in memory and at rest, unless a space it holds
  grants this one, or did, or is restricted under it: that space judges
  what members wrote there through this one by the roster they had then,
  so the device keeps this space's past. It also waits while it asks for document units it
  collected under a snapshot that turned void, or while a snapshot made
  after the checkpoint stands for units of that past it collected and a
  checkpoint waiting for votes, or one that another device administering
  the space then or since may have proposed before receiving the snapshot,
  could still make that snapshot late. That wait ends once a checkpoint
  that includes the snapshot takes effect. Once it forgot, it collects
  nothing under a snapshot made after the checkpoint that covers document
  units of that past, until a later checkpoint holds that snapshot and it
  forgets again. It ignores a copy of a unit of that past it no longer
  holds, and drops one it took in before, as it opens or once the
  checkpoint it keeps can place it;
- a device of a person does the same for the person's device list;
- a membership change that removes or lowers someone changes the space's
  keys, and when a checkpoint leaves such a change out (it is late) or the
  change is void, no new member is ever given the key it is sealed under.
  The first writer in turn that read the change publishes its key once,
  sealed for the current members, so that members who join later, and a
  member's new devices, read it, take the checkpoint into effect, and see
  the member list everyone else sees.

A device keeps working while a checkpoint waits for votes: members read and
write as before. A member removed meanwhile is out at once of the member
list and the levels, and a member lowered meanwhile is lowered at once. On
a device that follows the checkpoint, a removal signed after it leaves the
member out of the keys at once too: the member reads nothing that device
writes after the removal.

A space that grants a team answers a removal from the team while the
team's first checkpoint waits as it answers any other: its upkeep changes the
space's keys, and the member who reached the space only through the team
reads nothing written there after that. From that key change on, the
space refuses what that member writes there. When the team's removals fall
on both sides of its waiting checkpoint, the team changes its own keys once
more first, and until the space has answered that, every device that knows
of the removals writes nothing there. Upkeep then rests: a few key changes
in each space, up to five in the team when its administrators run upkeep
before they have exchanged what they signed.

A partial device in the team may be unable to order the waiting checkpoint
until it takes effect. If that device and another member answered the
team's key changes in the space above at the same time, members who reach
that space only through the team read nothing written there from then on
while the checkpoint waits. They keep `write`, and others read what they
write. Once the checkpoint takes effect, they read everything again within
a few upkeep passes, also when only full devices run upkeep: a member's
device that holds the space's keys delivers them to the team, which every
current member of the team then reads with, and a member removed from the
team before then does not.

A member admitted "from now on" after a checkpoint that still waits cannot
open that checkpoint's record, which their snapshot does not carry, so they
read and write nothing in the space. Admit newcomers with history while a
checkpoint waits.

A member admitted "from now on" does not hold what was written before it
joined, so it cannot work out a checkpoint whose record counts any of it.
Its device does not propose such a checkpoint (`propose_checkpoint` fails
with `Error::NotAllowed`), and waits on one that another administrator
proposes: it neither votes for it nor follows it, and does not list it
among the bad ones. What it writes meanwhile counts as late (`Late`) on
the devices where that checkpoint is in effect. The wait ends once the
device holds those edits, as it comes to when the member is granted the
space's history. Where such a member administers, the checkpoint waits
for its vote as for any administrator that has not voted, until the
member is excused, for example removed or marked dormant. Admit
administrators with history.

A device writes a checkpoint's record in the second form, with feature 4,
when the first form would not name the administrator slots its cut
carries: after an administrator was admitted, enrolled, or raised to
administer again since the checkpoint in effect, or while the record in
effect gives an administrator no slot. The next record is in the first
form again once the first form names them. A device of a version that
reads only the first form holds such a checkpoint, and its space reports
that it needs a later version (`Space::needs_later_version`).
`Space::checkpoints` (`space.checkpoints()`) lists, for each pending
checkpoint, the features its record uses (`uses`), the administrators it
waits for that have stated none of them (`not_stated`, `notStated` in the
browser package), and the administrators whose slots its record leaves out
(`slots_left_out`, `slotsLeftOut`). An administrator in `not_stated` may
need a later version before it can vote.

A device votes for a checkpoint whose record leaves an administrator's
slot out as for any other, and its pseudonym votes for that checkpoint's
cut also once the checkpoint is in effect in its view, whichever device
voted last. Once it is in effect, that administrator's device proposes
the next checkpoint itself, as soon as none waits for votes and its rank
delay among the administrators left without a slot has passed, signed by
the pseudonym enrolled in its slot: its record names the slot again.
Where that device does not answer, another administrator marks it
dormant if the next checkpoint would wait for it, has a checkpoint in the
second form take effect, and then removes or demotes it: the device signs
the change with no twin, and first disowns the slot no record entry
names, unless another administrator still lacks a slot. In the world of
a first-form checkpoint that leaves an administrator without a slot, no
device removes or demotes that administrator (`Error::NotAllowed`).

While the checkpoint a device follows waits for votes, the device removes
or demotes an administrator only when that checkpoint's record asks the
same of the change as the record in effect: the same slot lowered, or
none. Otherwise the change fails with `Error::NotAllowed`; make it again
once the checkpoint has taken effect.

### What a device keeps of the past

A device that forgets what came before a checkpoint keeps, for each unit of
that past it still holds, what it read of it: whether the unit was applied
or refused, the capabilities its author held there, who wrote it, with the
names the roster gave them then, and what voided it. Documents, tables and their history read the same before and
after forgetting, and after a restart. For each event it drops, it keeps
which checkpoints that event gives the events written on it, so that it
judges an event on a dropped event as a device that holds the dropped
event does.

A device a member adds after a checkpoint, such as a person's new phone,
is handed the keys from before the checkpoint by the upkeep of a device
that kept that past, and then reads what the member's other devices read.
A device that forgot hands over none of them, so where every device of the
space forgot, the new device gets no key from before the last "from now
on" admission that preceded the checkpoint. Where members add devices to a
space that ever admitted someone "from now on", keep one device of a
member that can write with `forget` off.

A newcomer that starts from a checkpoint holds none of that past. It reads
each document and table as the state the sender signed at the checkpoint,
holds no unit from before it, and its history shows no author for those
edits: it begins at the checkpoint.

A space that grants another space, or is restricted under it, reads that
space's whole history, each part as it was judged. A device that started
from the granted space's checkpoint, or forgot its past before it followed
the granting space, cannot tell whether someone who left before that
checkpoint wrote in the granting space through it, nor in a space that
grants the granting space. It keeps such units pending: it shows none of
them, nor the later edits of a document that build on them, and never
deletes them, while devices that hold that past show them. Someone who
left the granted space and was added to it again writes in the granting
space again: their device names the granted space's latest membership
changes in what it writes, so devices with and without that past show
it alike. A device that holds a change by an administrator of the
granted space that it cannot open yet does not show that text until it
can, and keeps the granting space's past until then. Their earlier
access stays answered for key rotations and other membership changes,
which they cannot sign there through that space. Devices of an earlier
version keep refusing what they write, and with it every later edit, by
anyone, of a document that builds on it, until they are updated.

A space that grants another space changes its own keys each time a
checkpoint of that space takes effect, by itself, at the first of its
writers able to. Until it has, its devices write nothing there: a write
fails with `Error::RotationDue` (`"rotation_due"`), which asks for nothing
but staying connected, and goes through once the keys have changed,
usually within half a minute.

A space with a person among its members whose device list has revoked a
device also changes its keys once more each time a checkpoint of the
space takes effect, at the first of its writers that holds that list. Its
devices write on meanwhile.

## What an application shows

A few outcomes need a person to decide or to know. The device reports each
as an event (`Device::events` in Rust, `device.events()` in the browser
package, `checkpointReports` in Swift and Kotlin), and the current
state is always one call away.

### A checkpoint waiting for administrators

A checkpoint takes effect only once each administrator has written after
it. A checkpoint's cut can list at most 512 administrator slots. A space
with more must remove some before it checkpoints. Keep administrators to
the people who will act on checkpoints. A device reads a space's checkpoint record as the record's chunks open, without holding the whole record. A device that already holds the checkpoint's past keeps only a digest of it: for a record near its 256 MiB cap (roughly 80,000 member devices), the read took about 5 seconds natively and 11 to 16 seconds in a browser on a recent laptop, in under 10 MB. A device that starts from the checkpoint keeps the record's members, about 320 MB for that record in the read alone, so a very large space still needs a device with that much memory to join it. `Event::CheckpointPending` (`"checkpointPending"`) names the
administrators it still waits for, `waiting_for`, and is reported again each
time that changes; `Space::checkpoints` (`space.checkpoints()`) lists every
pending checkpoint with the same field. Show the administrators an
application knows by name. An administrator whose device will not come
back, a lost phone for example, holds the checkpoint until a member that
outranks it, or a recovery member (below), removes it or demotes it below
administer: the checkpoint then stops waiting for it, on the devices and at
the peer alike. Marking it dormant excuses it on the devices only: the peer
still waits, and keeps the past it would otherwise delete. So to unblock a
checkpoint for good, remove or demote the lost administrator.
`Event::CheckpointInEffect` (`"checkpointInEffect"`) reports when it took
effect.

An administrator, a recovery member included, votes for a checkpoint
once each always-on peer it reaches holds the checkpoint, so that no peer
carries out an erasure the checkpoint could still make void. An
administrator that reaches no peer votes at once, so devices that sync
only with each other still checkpoint. While an administrator waits, what
it writes is concurrent with the checkpoint: it stays valid while the
checkpoint waits, and if the checkpoint takes effect its edits are sent
again after it, as any late edit is. The administrator that proposed a
checkpoint voted by proposing it, so what it writes next comes after the
checkpoint at once. A member that does not administer waits for nothing,
unless a junior administrator lowered it from `administer` since the last
checkpoint: what it writes comes after the checkpoint at once, and is not
sent again when the checkpoint takes effect.

### Requests signed again

An erasure, or a release or restore of a document, that a device made at
the same time as a checkpoint is void once the checkpoint is in effect. The
device signs it again after the checkpoint by itself, and
`Event::RequestSignedAgain` (`"requestSignedAgain"`, `RequestSignedAgain`
in Swift and Kotlin) names the late request. A peer that the device did not
reach in time may already have carried out such an erasure: it then
answers that the space is erased, though the checkpoint kept it, and
`Event::ErasedWhileLate` (`"erasedWhileLate"`) says so, naming who asked
for the erasure. Move the space to another peer, or give it up.

A device that erased a space keeps a few records of it until each peer it
reaches says the space is erased there. If a peer has not said so after
seven days, the device tells the application which peers have not, and
asks on until they do or the application gives the space up. If a peer
answers that a checkpoint made the erasure late, naming the checkpoint and
whether the device still administers the space there, the device tells the
application at once. When it still administers it, it asks the space's
administering devices for a welcome, fetches the space again, and erases
it again after the checkpoint; when it does not, it says that it can no
longer erase the space, which lives on at that peer. When its
administrator slot is held by another pseudonym, another installation of
the same device or another holder of the slot's token, no enrolment of it
can succeed: `Event::SlotHeld` says so, naming the holder when the device
can tell, and the user erases from that installation, or another
administrator erases the space or repairs the slot. That answer is the
peer's word, which the device cannot check without the space's keys, so
it only reports and asks on it. Nothing is left undone
without the application being told: `Event::ErasureUnanswered`
(`"erasureUnanswered"`) names the peers that have not answered past the
seven days, `Event::ErasureLateAtPeer` (`"erasureLateAtPeer"`) the peer that
answered with such a checkpoint, and `Event::ErasureVoid` (`"erasureVoid"`)
says the erasure is void; an erasure signed again is a
`RequestSignedAgain`. `Device::give_up_space` (`device.giveUpSpace(id)` in
the browser package, `giveUpSpace` in Swift and Kotlin) gives the space up:
the device stops asking and forgets what it kept of it.

### Membership changes to make again

A membership change made at the same time as a checkpoint, on a device that
had not seen it yet, comes too late: it is void once the checkpoint is in
effect. An administrator's device that follows the checkpoint while it waits
signs its own such removals and demotions of members who do not administer
again after it, before it votes, so that they still count when it takes
effect. Anything it writes after the checkpoint votes for it, an edit as
much as its upkeep, so it signs them again before the first such event, at
most 256 to an event. It leaves out a change the checkpoint's world
refuses, such as the removal of a member another administrator removed
already, and a change whose event would be too large even alone: these
become late. While it cannot sign them for a reason that clears by itself,
such as a sync or a key it waits for, it writes nothing there, except the
anchor that keeps a space's bounded window open
([ext-guests.md](spec/ext-guests.md), 3.4): once that window has elapsed,
that anchor is its vote, and the removals go first once the window is open
again. The device signs its own late removals and demotions again by itself,
unless someone has let the member in again or raised their level since the
checkpoint, and sends its late edits again. A lowering or a new label since
does not stop it. It does not repeat a late grant or a raised level, because
the person may no longer want it. `Event::Late` (`"late"`) lists those
changes, and the removals and demotions it does not or cannot sign again, and
`Space::late_changes` (`space.lateChanges()`) gives the current list: each
with the member it named, what it did (`grant`, `change`, `remove` or
`other`) and the level it set. Show them to the administrator who made them,
and let them make each again with the usual calls, such as
`Space::set_level` or an invitation.

An edit another member made over a late edit, anywhere in the same
document, is out of the document at every device until the late edit is
sent again: its history entry shows `Effect::Waiting("LoroDependsOnRefused")`.
It returns as it was written once the late edit's author is back online.
If that author is removed instead, or reads only, the edit's own device
writes it again by itself at its next upkeep, and withdraws the waiting
one so that the text reads once if the late edit returns after a new grant
([one-document.md](one-document.md)). In the browser such edits wait.

### A device the device list left out

A device added to a person's device list at the same time as a list
checkpoint is left out of the list once the checkpoint takes effect, like a
late membership change, and the device does not add it again by itself:
the new device then reaches none of the person's spaces. Admit it to the
person again. A list checkpoint waits for each of the person's devices to
sign something after it; `Event::ListCheckpointPending`
(`"listCheckpointPending"`) and `Device::list_checkpoints`
(`device.listCheckpoints()`) name the devices it waits for. A device that
will not come back can be taken off the list with `Device::remove_device`
(`device.removeDevice(id)`), which stops the wait.

### A rival checkpoint while history is fetched

Two groups of administrators that cannot reach each other can each make a
checkpoint at the same time. A device that already forgot what came before
its own checkpoint needs the other one's past to decide between them. It
fetches that past by itself from a member or a peer that kept it, and every
change of the space waits until it has. `Event::CheckpointRival`
(`"checkpointRival"`, `status.rivals`) reports it; show that the space is
catching up rather than that it failed. `Event::ListCheckpointRival` is the
same for the person's device list.

### A space that needs a later version

A checkpoint's record, a space's descriptor or a roster change can use
something a later version of Frasil defines. A device whose build lacks it
holds that checkpoint and everything after it, never votes for it or builds
on it, does not start from it when a snapshot names it, and treats one that
rivals its own checkpoint as a rival it can never decide. It reads what it
judged before and signs nothing more in the space: each write there fails
with `Error::NeedsLaterVersion` (`"needs_later_version"`).
`Event::NeedsLaterVersion` (`"needsLaterVersion"`) reports it each time a
space comes to need it, whatever brings that about, such as a checkpoint's
record that arrives after the checkpoint. A stream of events made while a
space needs it already, as after the device opens, reports it first.
`Space::needs_later_version` gives the current answer; ask the person to
update the application. It is true exactly when `Space::update_state`
(below) is `Now`: `update_state` is the same answer with its earlier step,
`Soon`, and the features and administrators behind it.

### Soon and now

`Space::update_state` (`space.updateState()`) says whether a space needs a
later version, and how soon:

| `need` | What it means | What the application does |
|---|---|---|
| `None` (`"none"`) | Nothing this build lacks is used or announced. | Nothing. |
| `Soon` (`"soon"`) | An administrator's device announced that the space is going to need features this build lacks: `missing` lists their numbers, `asked_by` the administrators' devices. Reading and writing go on exactly as before. | Show a notice, such as "An update will be needed to keep editing this space." |
| `Now` (`"now"`) | The space uses something this build lacks: exactly when `needs_later_version` is true. Each write fails with `Error::NeedsLaterVersion`. | Make the document read-only, say "Update to keep editing. You can still read what is here.", and keep any text whose write was refused. |

`Soon` only informs: nothing is refused, held, delayed or reordered because
of it. Only an administrator's announcement counts, and it stops counting
when that device withdraws it or no longer administers the space. A device
that is already the newest version available should not ask for an
update: name the administrator that asked instead. Frasil keeps every
change it accepted, an edit made offline before the space stopped
included; a write it refused under `Now` was never accepted, and only the
application holds that text.

`Event::UpdateStateChanged` (`"updateStateChanged"`) reports each change of
the state, back to `None` included, and a stream of events made while a
space needs anything reports it first. `Event::NeedsLaterVersion` still
comes, first, when the state becomes `Now`. A space the device forgets is
reported no more.

Each device states the features its build implements, by number, in each
space where it writes: with its next unit there, whenever its latest
statement there does not state them. `Space::device_features`
(`space.deviceFeatures()`) lists every device that reaches the space with
its level and `stated`, the numbers of its latest statement, or `None`
(`null`) when this device holds no statement of it, and `missing`, the
features the space is going to need, as `update_state` counts its
administrators' statements, that `stated` leaves out: all of them for a
device that states none.
A device states nothing until it writes a unit in the space, a member at
`read` never does, and a device of a build that writes no statements
never does: show `None` as "not confirmed", not as "out of date". A
device that updated states its earlier features until it writes there
again. A statement is the device's own claim; it never carries
the application's version, and it changes nothing a device judges or
writes.

An administrator's list of devices that have not confirmed they are ready
is the devices of `device_features` whose `missing` is not empty. Show it
as a count, such as "3 devices have not confirmed they are ready.", with
each device's missing features on request. A device on that list may run
an earlier version, or may have updated and not written in the space
since: say "not confirmed", never "out of date". A device leaves the list
once its next unit in the space carries a statement of the features, and
the whole list empties when the administrators withdraw their needs.

### A checkpoint the device keeps out of

A checkpoint can drop this device as an administrator while the device's
own view says it still is one, for example when an administrator that was
removed at the same time proposed it. The device then writes nothing that
builds on it, so it never votes for it. A device that has already written
after the checkpoint keeps writing after it, since each change it makes
follows its previous one; it has voted already, or has no vote.
`Event::CheckpointWithheld` (`"checkpointWithheld"`) reports the checkpoint
in both cases, and `status.withheld` lists it only for a device that keeps
out of it. Tell the administrators: another administrator should check who
proposed the checkpoint. `Event::BackdatedCheckpoint`
(`"backdatedCheckpoint"`, `status.backdated`) reports, to administrators, a
checkpoint whose proposer a removal made at the same time removes, with
that removal.

Until a contested checkpoint takes effect, no other can be proposed. It
takes effect once every administrator it waits for has voted or is
excused, for example removed, demoted below `administer` or marked dormant
after it by an administrator that outranks them (roster.md, 3.15.4 Votes
and effect). A
contest settles in two steps, both after the checkpoint and both signed by
an administrator that outranks the members concerned: the lowering made
beside the checkpoint is made again, which excuses the member it lowers,
and the member that made that lowering is excused. Excusing that member
alone voids its lowering at the devices that follow the checkpoint, but
not at the device of the member it lowered: that device still counts the
lowering, keeps out of the checkpoint, and so never votes for it.

### What is void

`Event::BadCheckpoint` (`"badCheckpoint"`) reports a checkpoint whose
record does not match its past: it never takes effect, and this device
never votes for it. A device that cannot yet read a membership change in
that past, such as a member that joined after a void one, holds the
checkpoint instead, and judges it once a writer hands it that change's key.
`Event::MixedCut` (`"mixedCut"`) reports an event that mixes history from
both sides of a checkpoint; it is void. Neither needs a person's decision,
but both are worth logging.

## Ranks

Every administrator holds a rank, 0 to 255; a larger rank outranks a
smaller one, and the space's creator holds 255. Nobody changes or removes
an administrator of a higher rank, nor grants a rank above its own: such a
change is void (`HigherRank`), and the device refuses it before signing.
When two administrators remove each other at the same time, the higher
rank stands, and between equal ranks the more senior. A rank never changes
in place: `Space::set_rank` (`space.setRank()`) lowers the member, then
raises it again. Grant administrators with `Engine::grant_administrator`
or `Space::raise` (`space.raise(member, rank)`), which take the rank
explicitly; `Event::RankAttemptRefused` (`"rankAttemptRefused"`) reports a
change void as `HigherRank`.

A recovery member is an administrator at the top rank marked dormant:
checkpoints do not wait for it, and it can excuse or remove any member, a
lost top-rank device among them. Make one with `Space::make_recovery_member`
(`space.makeRecoveryMember(member)`), from a device at the top rank, and
keep its device somewhere safe, offline if you can. `Space::set_dormant`
(`space.setDormant(member, on)`) marks or unmarks an administrator, and
`Space::recovery_members` (`space.recoveryMembers()`) lists them; a member
of `Space::members` says whether it is `dormant`. To excuse a lost
administrator from a checkpoint that waits for it, the recovery member
removes it or demotes it below administer; marking it dormant excuses it on
the devices only, not at the peer (above).

Name the ranks in the application. Keep the top rank on few, well-guarded
devices and give day-to-day administrators a lower one: a stolen device at
the top rank can take the space. Set up a recovery member at the top rank:
a checkpoint waits for every administrator it hears, and without a
recovery member a lost top-rank device stops checkpoints for good. A
device that a list checkpoint drops loses its earlier work in every space
too.

## The policy

`Options::checkpoint_policy` sets what the device does by itself as it
opens, and `Device::set_checkpoint_policy` (`device.setCheckpointPolicy(policy)`
in the browser package, `setCheckpointPolicy` with a `CheckpointPolicy` record
in Swift and Kotlin) changes it later:

| Setting | Default | What it does |
| --- | --- | --- |
| `propose` | on | Whether an administrator's device proposes checkpoints by itself, and a device proposes them for its person's device list. Off, the application proposes with `Space::propose_checkpoint` (`space.proposeCheckpoint()`) and `Device::propose_list_checkpoint`, or never. |
| `forget` | off | Whether the device forgets what came before a checkpoint once it is in effect, in a space and in its person's device list. Off, it keeps the whole history. A space that a space the device holds grants, or granted, or is restricted under, keeps its history either way. |
| `roster_events` (`rosterEvents`) | 1,024 (`PROPOSE_AT_ROSTER_EVENTS`) | How many membership changes, or device-list events, since the last checkpoint call for the next one. |
| `frame_bytes` (`frameBytes`) | 4 MiB (`PROPOSE_AT_FRAME_BYTES`) | How many bytes of frame events since the last checkpoint call for the next one. |

In Rust, build a policy from `CheckpointPolicy::KEEPING` (the default:
proposes, forgets nothing), `CheckpointPolicy::AUTOMATIC` (proposes and
forgets) or `CheckpointPolicy::MANUAL` (no proposals, forgets), with
`.proposing(on)`, `.forgetting(on)` and
`.proposing_at(roster_events, frame_bytes)`. In the browser package,
fields left out take their default, so `{ forget: true }` turns forgetting
on; in Swift and Kotlin, `CheckpointPolicy(forget: true)` does. A threshold
of 0 counts as 1.

The device's upkeep starts as it opens, and its first pass reads the policy
at once. The default forgets nothing, so forgetting can be turned on with
`Options::checkpoint_policy` or with `Device::set_checkpoint_policy` after
the open. A device that opened with forgetting on and is set to keep after
the open may already have forgotten, and a device does not take back what
it forgot. The policy is not stored, so give it at each open. The
browser package and the Swift and Kotlin bindings take no policy at open:
their devices set it with `setCheckpointPolicy` after the open.

Votes are not part of the policy: a device that administers always votes
for the checkpoint it follows, so that the space's checkpoints can take
effect.

`Space::checkpoints` also says how far the space has grown since the last
checkpoint (`roster_events_since`, `frame_bytes_since`), which checkpoint the
device follows, and whether it forgot what came before the one in effect
(`forgot`).

## Peers

An always-on peer keeps a checkpoint's past for a while after the
checkpoint takes effect, so that a device that was away can still fetch
what it missed, then deletes it. How long is the peer's setting; see
[Self-hosting a peer](self-hosting.md#checkpoints).

A retained erasure can be retried immediately with `Device::retry_erasure`
(`device.retryErasure(id)` in the browser package). A late answer reports
`ErasureCheckpoint` (`erasureCheckpoint`), including the checkpoint and the
slot standing the residue checked without space keys. Standing 0, or standing
1 with an empty cut entry, sends signed welcome requests to the saved administrators and reports
`ErasureAwaitingWelcome` (`erasureAwaitingWelcome`). The residue stays while
waiting. Pending welcome requests are renewed daily with fresh request IDs;
`retry_erasure` renews them immediately. Standing 2 reports `ErasureCannotErase` (`erasureCannotErase`): the
peer still holds the space and says the device can no longer erase it.
Administrators answer only verified requests from current members, with a
welcome and snapshot; a request never changes membership. After fetching,
the device judges the checkpoint and signs its erasure again or reports
`ErasureVoid` (`erasureVoid`) or `SlotHeld` (`slotHeld`). The application may give the space up at any time.

A contradictory late answer reports `PeerError` (`peerError`) with the encoded,
untrusted answer. It counts as unanswered and leaves the residue intact.

A slot already enrolled to another installation after the checkpoint cannot
be enrolled a second time (`AlreadyEnrolled`). That installation must carry
out the erasure, or an administrator must replace the slot before this
installation can enrol again. The late-erasure report is not a confirmation
that any peer deleted the space.

When another pseudonym holds this device's administrator slot, `SlotHeld`
(`slotHeld` in JavaScript) names the space and holding root or enrolment,
identifies the holder as another installation of this device, another device,
or unknown, and says whether this device's erasure waits on it. A residue
has no keys and reports unknown. It keeps asking peers, without requesting
a welcome for a slot the cut names as held. Use the other installation to
administer, or ask another administrator to disown the slot and grant a new
one. An occupied slot cannot be enrolled again.

`Event::PeerNeedsVersion` (`"peerNeedsVersion"`) names a space and peer
that keeps a cut using a reserved key but cannot follow its checkpoints.
Use a later version of that peer to resume checkpoint processing.
