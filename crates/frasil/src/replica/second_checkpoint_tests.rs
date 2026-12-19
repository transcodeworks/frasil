//! Units written between two checkpoints of the chain in effect (roster.md,
//! 3.15.5 "Verdicts"; units.md, 3.17 "The past of a kept checkpoint"): a
//! replica that keeps everything reads each one's author, attribution and
//! voiding events in the view that judged it, the world of the checkpoint
//! before, never in the view with no checkpoint, where every event after
//! the first checkpoint is held pending. So the second checkpoint hides
//! nobody's writing: not that of a writer granted between the two, however
//! they came in, a guest whose session then ran out and a writer reaching
//! a carve-out through its parent included, nor that of a writer from
//! before the first where devices forgot under it, nor what others typed
//! inside it, nor files, tables or a restricted space's documents; a third
//! checkpoint neither, nor a checkpoint that loses to a rival after the
//! text was read under it. What the write rule or the adapter refuses
//! stays refused; a replica that forgot shows what one that kept
//! everything shows; the verdicts, roster, seniorities and the next
//! checkpoint's record are those of the reading in the view with no
//! checkpoint. And a replica does not collect a unit whose content it
//! applies while the state it uses for the stream does not include it,
//! whatever another snapshot's state holds (units.md, 3.7 Collecting, "At
//! a replica"); it collects a refused unit, and a kept one once the state
//! in use includes it.

use crate::adapters::ContentOutcome;
use crate::advanced::{AdapterRegistry, Engine, Platform};
use crate::checkpoints::CheckpointPolicy;
use crate::platform::{Clock, ManualClock};
use frasil_events::{EventId, kind};
use frasil_space::{HistoryMode, Level, MemberRef, Via};
use frasil_units::stream::Opening;
use std::collections::BTreeMap;
use std::sync::Arc;

/// A device in memory that proposes and forgets only when a test says so.
async fn device(key: u8) -> Engine {
    stored(key, Platform::memory()).await.0
}

/// A device whose store outlives it: [`Stored::open`] opens it again.
struct Stored {
    platform: Platform,
    sealed: Vec<u8>,
    key: u8,
}

impl Stored {
    async fn open(&self) -> Engine {
        let device = Engine::open(
            self.platform.clone(),
            &self.sealed,
            &[self.key; 32],
            AdapterRegistry::with_builtins(),
        )
        .await
        .expect("opened again");
        device.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
        device
    }
}

async fn stored(key: u8, platform: Platform) -> (Engine, Stored) {
    let (device, sealed) = Engine::create(
        platform.clone(),
        &[key; 32],
        AdapterRegistry::with_builtins(),
    )
    .await
    .expect("a device");
    device.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
    let sealed = sealed.to_vec();
    (
        device,
        Stored {
            platform,
            sealed,
            key,
        },
    )
}

async fn grant(by: &Engine, space: EventId, to: &Engine, level: Level) -> EventId {
    by.grant_device_at(
        space,
        to.public_keys().clone(),
        level,
        (level == Level::Administer).then_some(255),
        HistoryMode::WithHistory,
        Via::Code,
    )
    .await
    .expect("a grant")
}

/// Every event `from` holds, then the objects `to` lacks; what `to` still
/// wants by ID, answered `Missing`.
async fn carry(from: &Engine, to: &Engine, space: EventId) {
    to.follow(space).await;
    to.ingest(space, from.events(&space).await)
        .await
        .expect("ingested");
    for _ in 0..8 {
        for locator in to.missing_objects(&space).await {
            if let Some(stored) = from.stored_object(&space, &locator).await {
                let _ = to.receive_object(space, &locator, &stored).await;
            }
        }
        let wanted = to.read(&space, |r| r.wanted()).await.unwrap_or_default();
        if wanted.is_empty() {
            break;
        }
        to.take_truncated(space, &wanted).await.expect("taken");
    }
}

async fn both(a: &Engine, b: &Engine, space: EventId) {
    carry(a, b, space).await;
    carry(b, a, space).await;
}

/// Takes every event `device` signed in the space as durable at a peer.
async fn durable(device: &Engine, space: EventId) {
    let pending = device.outbox(&space).await;
    device
        .acknowledge(space, crate::outbox::Acknowledger::Peer([1; 32]), &pending)
        .await
        .expect("acknowledged");
}

async fn write(device: &Engine, space: EventId, doc: &Opening, words: &str) {
    device
        .edit_document(space, doc, |d| {
            let body = d.get_text("body");
            body.insert(body.len_unicode(), words).unwrap();
        })
        .await
        .expect("an edit");
}

async fn text(device: &Engine, space: EventId, doc: &Opening) -> String {
    device
        .document(&space, &doc.stream())
        .await
        .map(|d| d.get_text("body").to_string())
        .unwrap_or_default()
}

async fn in_effect(device: &Engine, space: EventId) -> Option<EventId> {
    device
        .checkpoint_status(&space)
        .await
        .expect("a space")
        .in_effect
        .map(|id| EventId(*id.as_bytes()))
}

/// The units a device holds, in canonical order.
async fn units(device: &Engine, space: EventId) -> Vec<EventId> {
    device
        .read(&space, |r| {
            let log = r.log().expect("a log");
            log.canonical()
                .into_iter()
                .filter(|id| log.event(*id).is_some_and(|e| e.kind() == kind::UNIT))
                .collect()
        })
        .await
        .expect("a space")
}

/// The units `by` signed that `device` holds.
async fn units_of(device: &Engine, space: EventId, by: &Engine) -> Vec<EventId> {
    let author = by.device_id();
    let mut out = Vec::new();
    for id in units(device, space).await {
        let event = device.read(&space, |r| r.event(id).cloned()).await.unwrap();
        if event.is_some_and(|e| *e.author() == author) {
            out.push(id);
        }
    }
    out
}

/// The units of a stream that `by` signed and `device` holds.
async fn units_in(device: &Engine, space: EventId, by: &Engine, doc: &Opening) -> Vec<EventId> {
    let stream = doc.stream();
    let mut out = Vec::new();
    for id in units_of(device, space, by).await {
        let event = device.read(&space, |r| r.event(id).cloned()).await.unwrap();
        if event
            .and_then(|e| frasil_units::Unit::from_event(e).ok())
            .is_some_and(|unit| unit.body.stream == stream)
        {
            out.push(id);
        }
    }
    out
}

async fn outcome(device: &Engine, space: EventId, id: EventId) -> Option<ContentOutcome> {
    device
        .read(&space, |r| r.content_outcome(&id))
        .await
        .expect("a space")
}

/// The name of a unit's class, or "valid".
async fn verdict(device: &Engine, space: EventId, id: EventId) -> String {
    device
        .read(&space, |r| match r.status(&id) {
            None => "none".to_owned(),
            Some(status) => status.class().map_or_else(
                || "valid".to_owned(),
                |class| frasil_base::errors::Class::name(class).to_owned(),
            ),
        })
        .await
        .expect("a space")
}

/// Whether a device attributes a unit to `member`.
async fn attributed_to(device: &Engine, space: EventId, id: EventId, member: MemberRef) -> bool {
    device
        .read(&space, |r| {
            r.authorship(&id)
                .is_some_and(|found| found.paths.iter().any(|(path, _)| *path == member))
        })
        .await
        .expect("a space")
}

/// The text, and for each unit its verdict, content outcome, attribution
/// and voiding events.
async fn shown(device: &Engine, space: EventId, doc: &Opening, among: &[EventId]) -> String {
    let per_unit = device
        .read(&space, |r| {
            among
                .iter()
                .map(|id| {
                    format!(
                        "{id:?} {:?} {:?} {:?} {:?}",
                        r.status(id),
                        r.content_outcome(id),
                        r.authorship(id),
                        r.unit_voiders(id)
                    )
                })
                .collect::<Vec<_>>()
        })
        .await
        .expect("a space");
    format!(
        "{}\n{}",
        text(device, space, doc).await,
        per_unit.join("\n")
    )
}

/// Alice administers alone and writes "0"; Carol writes and keeps
/// everything. The first checkpoint is in effect at both.
struct World {
    alice: Engine,
    carol: Engine,
    space: EventId,
    doc: Opening,
}

async fn world_of(alice: Engine) -> World {
    let carol = device(3).await;
    let space = alice.create_space().await.unwrap();
    let doc = alice.new_document().unwrap();
    write(&alice, space, &doc, "0").await;
    grant(&alice, space, &carol, Level::Write).await;
    both(&alice, &carol, space).await;
    let c1 = alice.propose_checkpoint(space).await.unwrap();
    both(&alice, &carol, space).await;
    assert_eq!(in_effect(&carol, space).await, Some(c1));
    World {
        alice,
        carol,
        space,
        doc,
    }
}

async fn world() -> World {
    world_of(device(1).await).await
}

/// The next checkpoint, Alice's vote for the last one cast first, then
/// Alice's " z" after it; in effect at Alice, Carol and `others`.
async fn next_checkpoint(w: &World, others: &[&Engine]) -> EventId {
    w.alice.acknowledge_checkpoint(w.space).await.unwrap();
    let c = w.alice.propose_checkpoint(w.space).await.unwrap();
    write(&w.alice, w.space, &w.doc, " z").await;
    for other in others.iter().copied().chain([&w.carol]) {
        carry(&w.alice, other, w.space).await;
    }
    assert_eq!(in_effect(&w.alice, w.space).await, Some(c));
    assert_eq!(in_effect(&w.carol, w.space).await, Some(c));
    c
}

/// The units whose verdict is valid and whose content is refused for
/// want of the author's capabilities.
async fn none_refused(device: &Engine, space: EventId) -> Vec<EventId> {
    let mut out = Vec::new();
    for id in units(device, space).await {
        if verdict(device, space, id).await == "valid"
            && outcome(device, space, id).await
                == Some(ContentOutcome::Refused("CapabilityRefused"))
        {
            out.push(id);
        }
    }
    out
}

/// Each way a writer comes in between the two checkpoints, or changes
/// there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Way {
    WithHistory,
    FromNowOn,
    Person,
    PersonsLaterDevice,
    ReaderRaisedToWriter,
    #[cfg(feature = "ext-guests")]
    Guest,
    LoweredAfterWriting,
    RemovedAfterWriting,
    ThroughATeamSpace,
}

/// Dave becomes a writer after the first checkpoint by `way` and writes
/// " D"; the second checkpoint takes effect. His text stays at Alice, at
/// Carol and at his own device, attributed to him.
async fn writer_between(way: Way) {
    let alice = device(1).await;
    let carol = device(3).await;
    let dave = device(4).await;
    let space = alice.create_space().await.unwrap();
    let doc = alice.new_document().unwrap();
    write(&alice, space, &doc, "0").await;
    grant(&alice, space, &carol, Level::Write).await;
    let member = MemberRef::device(dave.device_id());
    if way == Way::ReaderRaisedToWriter {
        grant(&alice, space, &dave, Level::Read).await;
    }
    let person_of = async |of: &Engine| {
        let person = of.make_person(&[9; 32]).await.unwrap().person;
        alice
            .receive_list(of.list_events(&person).await)
            .await
            .unwrap();
        alice
            .grant_person(
                space,
                person,
                Level::Write,
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
        alice.publish_list(space, &person).await.unwrap();
        person
    };
    // A person granted before the checkpoint, whose later device writes.
    let early_person = match way {
        Way::PersonsLaterDevice => Some(person_of(&dave).await),
        _ => None,
    };
    carry(&alice, &dave, space).await;
    both(&alice, &carol, space).await;
    alice.propose_checkpoint(space).await.unwrap();
    both(&alice, &carol, space).await;
    carry(&alice, &dave, space).await;
    let mut writer = None;
    let mut team = None;
    let mut path = member;
    match way {
        Way::WithHistory | Way::LoweredAfterWriting | Way::RemovedAfterWriting => {
            grant(&alice, space, &dave, Level::Write).await;
        }
        Way::FromNowOn => {
            let admitting = alice
                .grant_device(
                    space,
                    dave.public_keys().clone(),
                    Level::Write,
                    HistoryMode::FromNowOn,
                    Via::Code,
                )
                .await
                .unwrap();
            let snapshot = alice.newcomer_snapshot(&space, admitting).await.unwrap();
            dave.adopt_snapshot(space, &snapshot.signed, snapshot.parts())
                .await
                .unwrap();
        }
        Way::Person => {
            path = MemberRef::person(person_of(&dave).await);
        }
        Way::PersonsLaterDevice => {
            let person = early_person.expect("the person");
            let phone = device(5).await;
            let (keys, proof) = phone.list_keys(&person, &dave.device_id());
            dave.add_device(keys, proof).await.unwrap();
            phone
                .adopt_person(person, dave.list_events(&person).await, &[9; 32])
                .await
                .unwrap();
            both(&dave, &alice, space).await;
            path = MemberRef::person(person);
            writer = Some(phone);
        }
        Way::ReaderRaisedToWriter => {
            alice.set_level(space, member, Level::Write).await.unwrap();
        }
        #[cfg(feature = "ext-guests")]
        Way::Guest => {
            let mut preset = frasil_space::ext_guests::Preset::new(Level::Write, [5; 16]);
            preset.history = HistoryMode::WithHistory;
            preset.via = Via::Code;
            alice
                .grant_guest(space, dave.public_keys().clone(), &preset)
                .await
                .unwrap();
        }
        Way::ThroughATeamSpace => {
            // Carol reads the team space, so that she can tell whom it
            // holds.
            let owner = alice.create_space().await.unwrap();
            grant(&alice, owner, &dave, Level::Write).await;
            grant(&alice, owner, &carol, Level::Read).await;
            alice.grant_space(space, owner, Level::Write).await.unwrap();
            for to in [&dave, &carol] {
                carry(&alice, to, owner).await;
            }
            path = MemberRef::space(owner.0);
            team = Some(owner);
        }
    }
    let dave = writer.unwrap_or(dave);
    carry(&alice, &dave, space).await;
    if let Some(owner) = team {
        carry(&alice, &dave, owner).await;
    }
    write(&dave, space, &doc, " D").await;
    carry(&dave, &alice, space).await;
    match way {
        Way::LoweredAfterWriting => {
            alice.set_level(space, member, Level::Read).await.unwrap();
        }
        Way::RemovedAfterWriting => {
            alice.remove(space, member).await.unwrap();
        }
        _ => {}
    }
    both(&alice, &carol, space).await;
    assert_eq!(text(&alice, space, &doc).await, "0 D", "{way:?}");
    let w = World {
        alice,
        carol,
        space,
        doc,
    };
    next_checkpoint(&w, &[&dave]).await;
    let theirs = units_of(&w.alice, space, &dave).await;
    assert!(!theirs.is_empty(), "{way:?}");
    let mut at = vec![("Alice", &w.alice), ("Carol", &w.carol)];
    if way != Way::RemovedAfterWriting {
        at.push(("Dave", &dave));
    }
    for (who, device) in at {
        assert_eq!(
            text(device, space, &w.doc).await,
            "0 D z",
            "{way:?} at {who}"
        );
        assert_eq!(
            none_refused(device, space).await,
            Vec::new(),
            "{way:?} at {who}"
        );
        for unit in &theirs {
            assert!(
                attributed_to(device, space, *unit, path).await,
                "{way:?} at {who}: {unit:?} attributed to {path:?}"
            );
        }
    }
}

#[tokio::test]
async fn a_writer_admitted_with_history_between_two_checkpoints_keeps_their_text() {
    writer_between(Way::WithHistory).await;
}

#[tokio::test]
async fn a_writer_admitted_from_now_on_between_two_checkpoints_keeps_their_text() {
    writer_between(Way::FromNowOn).await;
}

#[tokio::test]
async fn a_person_granted_between_two_checkpoints_keeps_their_text() {
    writer_between(Way::Person).await;
}

#[tokio::test]
async fn a_later_device_of_a_person_granted_before_keeps_its_text() {
    writer_between(Way::PersonsLaterDevice).await;
}

#[tokio::test]
async fn a_reader_raised_to_writer_between_two_checkpoints_keeps_their_text() {
    writer_between(Way::ReaderRaisedToWriter).await;
}

#[cfg(feature = "ext-guests")]
#[tokio::test]
async fn a_guest_granted_between_two_checkpoints_keeps_their_text() {
    writer_between(Way::Guest).await;
}

#[tokio::test]
async fn a_writer_lowered_after_writing_between_two_checkpoints_keeps_their_text() {
    writer_between(Way::LoweredAfterWriting).await;
}

#[tokio::test]
async fn a_writer_removed_after_writing_between_two_checkpoints_keeps_their_text() {
    writer_between(Way::RemovedAfterWriting).await;
}

#[tokio::test]
async fn a_writer_reaching_through_a_team_space_granted_between_keeps_their_text() {
    writer_between(Way::ThroughATeamSpace).await;
}

/// Alice, Carol and Dave, Dave granted after the first checkpoint and
/// writing " dave" before the second, which is in effect at all three.
async fn lost(alice: Engine) -> (World, Engine) {
    let w = world_of(alice).await;
    let dave = device(4).await;
    grant(&w.alice, w.space, &dave, Level::Write).await;
    carry(&w.alice, &dave, w.space).await;
    write(&dave, w.space, &w.doc, " dave").await;
    both(&dave, &w.alice, w.space).await;
    both(&w.alice, &w.carol, w.space).await;
    next_checkpoint(&w, &[&dave]).await;
    (w, dave)
}

#[tokio::test]
async fn a_third_checkpoint_keeps_the_text_of_writers_granted_before_each() {
    let w = world().await;
    let mut writers = Vec::new();
    let mut expected = "0".to_owned();
    for n in 0..3u8 {
        let writer = device(10 + n).await;
        grant(&w.alice, w.space, &writer, Level::Write).await;
        carry(&w.alice, &writer, w.space).await;
        let words = format!(" n{n}");
        write(&writer, w.space, &w.doc, &words).await;
        carry(&writer, &w.alice, w.space).await;
        expected.push_str(&words);
        writers.push(writer);
        next_checkpoint(&w, &writers.iter().collect::<Vec<_>>()).await;
        expected.push_str(" z");
        for (who, at) in [("Alice", &w.alice), ("Carol", &w.carol)]
            .into_iter()
            .chain(writers.iter().map(|writer| ("a writer", writer)))
        {
            assert_eq!(
                text(at, w.space, &w.doc).await,
                expected,
                "after checkpoint {}, at {who}",
                n + 2
            );
        }
    }
}

#[tokio::test]
async fn what_others_typed_inside_the_text_stays_with_it() {
    let w = world().await;
    let dave = device(4).await;
    grant(&w.alice, w.space, &dave, Level::Write).await;
    carry(&w.alice, &dave, w.space).await;
    write(&dave, w.space, &w.doc, " [dave writes]").await;
    both(&dave, &w.alice, w.space).await;
    carry(&w.alice, &w.carol, w.space).await;
    // Carol, a writer since before the first checkpoint, types inside
    // Dave's words.
    w.carol
        .edit_document(w.space, &w.doc, |d| {
            let body = d.get_text("body");
            let at = body.to_string().find("writes").unwrap();
            body.insert(at, "carol ").unwrap();
        })
        .await
        .unwrap();
    both(&w.carol, &w.alice, w.space).await;
    carry(&w.alice, &dave, w.space).await;
    assert_eq!(
        text(&w.alice, w.space, &w.doc).await,
        "0 [dave carol writes]"
    );
    next_checkpoint(&w, &[&dave]).await;
    for (who, at) in [("Alice", &w.alice), ("Carol", &w.carol), ("Dave", &dave)] {
        assert_eq!(
            text(at, w.space, &w.doc).await,
            "0 [dave carol writes] z",
            "at {who}"
        );
    }
}

#[cfg(all(feature = "adapter-blobs", feature = "adapter-records"))]
#[tokio::test]
async fn a_file_and_a_table_row_written_between_two_checkpoints_stay() {
    use frasil_adapter_records::{Changeset, Op, Records};
    use frasil_base::cbor::Value;
    use frasil_units::runtime::Stream;
    let w = world().await;
    let files = w.alice.new_stream(frasil_adapter_blobs::TYPE).unwrap();
    let table = w.alice.new_stream(frasil_adapter_records::TYPE).unwrap();
    w.alice
        .put_blob(w.space, &files, Some("before"), &[1; 64])
        .await
        .unwrap();
    let row = |clock: u64, value: u64| {
        Changeset::new(
            clock,
            vec![
                Op::insert_row("t", b"k".to_vec()),
                Op::set("t", b"k".to_vec(), "c", Value::Unsigned(value)),
            ],
        )
        .encode()
    };
    let clock_of = |r: &crate::replica::Replica, stream: &frasil_units::stream::StreamId| {
        r.stream(stream)
            .and_then(|s| s.as_any().downcast_ref::<Stream<Records>>())
            .map_or(1, |s| s.state().next_clock())
    };
    let stream = table.stream();
    w.alice
        .write_unit(w.space, &table, |r, _| Ok(row(clock_of(r, &stream), 1)))
        .await
        .unwrap();
    both(&w.alice, &w.carol, w.space).await;
    let dave = device(4).await;
    grant(&w.alice, w.space, &dave, Level::Write).await;
    carry(&w.alice, &dave, w.space).await;
    let (file, _) = dave
        .put_blob(w.space, &files, Some("dave's"), &[4; 64])
        .await
        .unwrap();
    let cell = dave
        .write_unit(w.space, &table, |r, _| Ok(row(clock_of(r, &stream), 4)))
        .await
        .unwrap();
    both(&dave, &w.alice, w.space).await;
    both(&w.alice, &w.carol, w.space).await;
    next_checkpoint(&w, &[&dave]).await;
    for (who, at) in [("Alice", &w.alice), ("Carol", &w.carol), ("Dave", &dave)] {
        for unit in [file, cell] {
            assert_eq!(
                outcome(at, w.space, unit).await,
                Some(ContentOutcome::Applied),
                "at {who}"
            );
        }
        let value = at
            .read(&w.space, |r| {
                r.stream(&stream)
                    .and_then(|s| s.as_any().downcast_ref::<Stream<Records>>())
                    .and_then(|s| {
                        s.state()
                            .rows()
                            .get("t")?
                            .get(b"k".as_slice())?
                            .get("c")?
                            .clone()
                    })
            })
            .await
            .unwrap();
        assert_eq!(value, Some(Value::Unsigned(4)), "at {who}");
    }
}

#[cfg(feature = "ext-restricted-spaces")]
#[tokio::test]
async fn a_writer_granted_between_two_checkpoints_of_a_restricted_space_keeps_their_text() {
    let alice = device(1).await;
    let carol = device(3).await;
    let dave = device(4).await;
    let parent = alice.create_space().await.unwrap();
    for member in [&carol, &dave] {
        grant(&alice, parent, member, Level::Write).await;
    }
    for member in [&carol, &dave] {
        carry(&alice, member, parent).await;
    }
    let space = alice.create_restricted(parent).await.unwrap();
    let doc = alice.new_document().unwrap();
    write(&alice, space, &doc, "0").await;
    grant(&alice, space, &carol, Level::Write).await;
    both(&alice, &carol, space).await;
    alice.propose_checkpoint(space).await.unwrap();
    both(&alice, &carol, space).await;
    grant(&alice, space, &dave, Level::Write).await;
    carry(&alice, &dave, parent).await;
    carry(&alice, &dave, space).await;
    write(&dave, space, &doc, " D").await;
    both(&dave, &alice, space).await;
    both(&alice, &carol, space).await;
    assert_eq!(text(&alice, space, &doc).await, "0 D");
    let w = World {
        alice,
        carol,
        space,
        doc,
    };
    next_checkpoint(&w, &[&dave]).await;
    for (who, at) in [("Alice", &w.alice), ("Carol", &w.carol), ("Dave", &dave)] {
        assert_eq!(text(at, space, &w.doc).await, "0 D z", "at {who}");
    }
}

/// Every unit before the latest checkpoint and after it names its author,
/// with one checkpoint in effect and with two.
#[tokio::test]
async fn units_before_and_after_the_latest_checkpoint_name_their_author() {
    let (w, dave) = lost(device(1).await).await;
    // One more unit of Carol's after the second checkpoint.
    write(&w.carol, w.space, &w.doc, " c").await;
    both(&w.carol, &w.alice, w.space).await;
    carry(&w.alice, &dave, w.space).await;
    for (who, at) in [("Alice", &w.alice), ("Carol", &w.carol), ("Dave", &dave)] {
        for (author, member) in [(&w.alice, &w.alice), (&w.carol, &w.carol), (&dave, &dave)] {
            let path = MemberRef::device(member.device_id());
            for unit in units_of(at, w.space, author).await {
                if verdict(at, w.space, unit).await != "valid" {
                    continue;
                }
                assert!(
                    attributed_to(at, w.space, unit, path).await,
                    "at {who}: {unit:?} by {path:?}"
                );
            }
        }
    }
    // With the first checkpoint alone in effect: a fresh space.
    let w = world().await;
    write(&w.carol, w.space, &w.doc, " after").await;
    both(&w.carol, &w.alice, w.space).await;
    let path = MemberRef::device(w.carol.device_id());
    let theirs = units_of(&w.alice, w.space, &w.carol).await;
    assert!(!theirs.is_empty());
    for unit in theirs {
        assert!(
            attributed_to(&w.alice, w.space, unit, path).await,
            "{unit:?}"
        );
    }
}

#[tokio::test]
async fn a_device_that_had_lost_the_text_shows_it_once_opened_again() {
    let (alice, at) = stored(1, Platform::memory()).await;
    let (w, _dave) = lost(alice).await;
    let World {
        alice, space, doc, ..
    } = w;
    drop(alice);
    let alice = at.open().await;
    assert_eq!(text(&alice, space, &doc).await, "0 dave z");
    assert_eq!(none_refused(&alice, space).await, Vec::new());
    write(&alice, space, &doc, " more").await;
    assert_eq!(text(&alice, space, &doc).await, "0 dave z more");
}

#[tokio::test]
async fn a_device_that_forgot_and_one_that_kept_everything_show_the_same() {
    let (w, dave) = lost(device(1).await).await;
    write(&dave, w.space, &w.doc, " after").await;
    both(&dave, &w.alice, w.space).await;
    carry(&w.alice, &w.carol, w.space).await;
    let all = units(&w.carol, w.space).await;
    let kept = shown(&w.carol, w.space, &w.doc, &all).await;
    assert!(kept.starts_with("0 dave z after\n"), "{kept}");
    assert_eq!(shown(&w.alice, w.space, &w.doc, &all).await, kept);
    durable(&w.alice, w.space).await;
    assert!(w.alice.forget_before_checkpoint(w.space).await.unwrap() > 0);
    let held = units(&w.alice, w.space).await;
    assert!(held.len() < all.len() || !held.is_empty());
    assert_eq!(
        shown(&w.alice, w.space, &w.doc, &held).await,
        shown(&w.carol, w.space, &w.doc, &held).await,
        "after forgetting"
    );
}

/// What the write rule or the adapter refuses stays refused across the
/// second checkpoint: a removed member's edit, a reader's, a writer's
/// lowered concurrently, and a suggester's direct edit.
#[tokio::test]
async fn refusals_stay_across_the_second_checkpoint() {
    let w = world().await;
    let (removed, reader, lowered, suggester) = (
        device(11).await,
        device(12).await,
        device(13).await,
        device(14).await,
    );
    let m = |e: &Engine| MemberRef::device(e.device_id());
    for d in [&removed, &lowered, &suggester] {
        grant(&w.alice, w.space, d, Level::Write).await;
    }
    grant(&w.alice, w.space, &reader, Level::Read).await;
    w.alice
        .set_suggester(w.space, m(&suggester), true)
        .await
        .unwrap();
    for d in [&removed, &reader, &lowered, &suggester] {
        carry(&w.alice, d, w.space).await;
    }
    write(&removed, w.space, &w.doc, " REMOVED").await;
    write(&lowered, w.space, &w.doc, " LOWERED").await;
    write(&suggester, w.space, &w.doc, " SUGGESTED").await;
    crate::device::SIGN_UNCHECKED.with(|unchecked| unchecked.set(true));
    write(&reader, w.space, &w.doc, " READER").await;
    crate::device::SIGN_UNCHECKED.with(|unchecked| unchecked.set(false));
    w.alice.remove(w.space, m(&removed)).await.unwrap();
    w.alice
        .set_level(w.space, m(&lowered), Level::Read)
        .await
        .unwrap();
    for d in [&removed, &reader, &lowered, &suggester] {
        carry(d, &w.alice, w.space).await;
    }
    both(&w.alice, &w.carol, w.space).await;
    let mut before = BTreeMap::new();
    for d in [&removed, &reader, &lowered, &suggester] {
        for unit in units_of(&w.alice, w.space, d).await {
            let found = (
                verdict(&w.alice, w.space, unit).await,
                outcome(&w.alice, w.space, unit).await,
            );
            before.insert(unit, found);
        }
    }
    let classes: Vec<String> = before
        .values()
        .map(|(verdict, outcome)| format!("{verdict} {outcome:?}"))
        .collect();
    for expected in ["RefusedByRemoval", "NotAWriter", "CapabilityRefused"] {
        assert!(
            classes.iter().any(|c| c.contains(expected)),
            "{expected}: {classes:?}"
        );
    }
    assert_eq!(text(&w.alice, w.space, &w.doc).await, "0");
    next_checkpoint(&w, &[]).await;
    for at in [&w.alice, &w.carol] {
        assert_eq!(text(at, w.space, &w.doc).await, "0 z");
        for (unit, found) in &before {
            let now = (
                verdict(at, w.space, *unit).await,
                outcome(at, w.space, *unit).await,
            );
            assert_eq!(&now, found, "{unit:?}");
        }
    }
}

/// A compaction written by a replica that did not apply Dave's text lists
/// his unit as left out while it covers it. A replica that applies it keeps
/// it when it collects, at once and once opened again, and still applies
/// it. Alice's edit after it rests on it, so the state leaves that out too,
/// and it names the units refused by the write rule and as content as
/// parents: they stay with it, so that it is placed and read once opened
/// again, and are collected once a state includes it.
#[tokio::test]
async fn units_a_compaction_left_out_but_the_replica_applies_are_not_collected() {
    let clock = Arc::new(ManualClock::new(100, Some(1_800_000_000)));
    let platform = Platform::memory().with_clock(clock.clone() as Arc<dyn Clock>);
    let (alice, at) = stored(1, platform).await;
    let (w, dave) = lost(alice).await;
    // A removed writer's edit, and a suggester's direct edit.
    let (removed, suggester) = (device(11).await, device(14).await);
    let m = |e: &Engine| MemberRef::device(e.device_id());
    for d in [&removed, &suggester] {
        grant(&w.alice, w.space, d, Level::Write).await;
    }
    w.alice
        .set_suggester(w.space, m(&suggester), true)
        .await
        .unwrap();
    for d in [&removed, &suggester] {
        carry(&w.alice, d, w.space).await;
    }
    write(&removed, w.space, &w.doc, " REMOVED").await;
    write(&suggester, w.space, &w.doc, " SUGGESTED").await;
    w.alice.remove(w.space, m(&removed)).await.unwrap();
    for d in [&removed, &suggester] {
        carry(d, &w.alice, w.space).await;
    }
    write(&w.alice, w.space, &w.doc, " a").await;
    let daves = units_in(&w.alice, w.space, &dave, &w.doc).await;
    let refused: Vec<EventId> = [
        units_in(&w.alice, w.space, &removed, &w.doc).await,
        units_in(&w.alice, w.space, &suggester, &w.doc).await,
    ]
    .concat();
    assert!(daves.len() == 1 && refused.len() == 2);
    // Compacted as by a replica that left Dave's units out of the state.
    crate::compaction::COMPACTED_WITHOUT.with(|left| left.borrow_mut().extend(daves.clone()));
    let snapshot = w.alice.compact(w.space, w.doc.stream()).await.unwrap();
    crate::compaction::COMPACTED_WITHOUT.with(|left| left.borrow_mut().clear());
    assert_eq!(verdict(&w.alice, w.space, snapshot).await, "valid");
    durable(&w.alice, w.space).await;
    clock.advance(8 * 86_400);
    let collected = w.alice.collect(w.space).await.unwrap();
    for unit in &daves {
        assert!(!collected.contains(unit), "Dave's {unit:?} collected");
    }
    for unit in &refused {
        assert!(!collected.contains(unit), "refused {unit:?} collected");
    }
    assert_eq!(text(&w.alice, w.space, &w.doc).await, "0 dave z a");
    let World {
        alice, space, doc, ..
    } = w;
    drop(alice);
    let alice = at.open().await;
    let collected = alice.collect(space).await.unwrap();
    for unit in &daves {
        assert!(!collected.contains(unit), "Dave's {unit:?} collected");
    }
    let held = units(&alice, space).await;
    for unit in &daves {
        assert!(held.contains(unit), "Dave's {unit:?} held");
        assert_eq!(
            outcome(&alice, space, *unit).await,
            Some(ContentOutcome::Applied)
        );
    }
    assert_eq!(text(&alice, space, &doc).await, "0 dave z a");
    // Compacted as usual, the state includes every unit the text needs.
    write(&alice, space, &doc, " b").await;
    alice.compact(space, doc.stream()).await.unwrap();
    let collected = collect_settled(&alice, space, &clock).await;
    for unit in daves.iter().chain(&refused) {
        assert!(collected.contains(unit), "{unit:?} kept");
    }
    assert_eq!(text(&alice, space, &doc).await, "0 dave z a b");
    // Opened again, with the checkpoint in effect: the text reads whole
    // from the later snapshot (units.md, 3.7 Collecting, "A checkpoint's
    // past").
    drop(alice);
    let alice = at.open().await;
    assert_eq!(text(&alice, space, &doc).await, "0 dave z a b");
}

/// One stored log read with the past of the checkpoint in effect in the
/// view with no checkpoint, then as it is now: only the units' content and
/// attribution differ; every verdict, the roster with its seniorities, the
/// policy, the key world and the record of the next checkpoint are equal.
#[tokio::test]
async fn reading_the_past_in_the_judged_view_changes_no_verdict_roster_or_record() {
    let (alice, at) = stored(1, Platform::memory()).await;
    let (w, dave) = lost(alice).await;
    write(&dave, w.space, &w.doc, " late").await;
    carry(&dave, &w.alice, w.space).await;
    let World {
        alice, space, doc, ..
    } = w;
    drop(alice);
    let mut seen = Vec::new();
    for whole in [true, false] {
        super::READS_PAST_IN_WHOLE_VIEW.with(|flag| flag.set(whole));
        let device = at.open().await;
        let heads = device.read(&space, |r| r.citable_heads()).await.unwrap();
        let record = {
            let mut state = device.lock().await;
            state.replicas.get_mut(&space).unwrap().checkpoints.propose = Some(heads.clone());
            let now = device.read_timeline(&mut state).await.unwrap();
            device
                .settle(&mut state, space, Vec::new(), now)
                .await
                .unwrap();
            let replica = state.replicas.get_mut(&space).unwrap();
            replica.checkpoints.propose = None;
            replica
                .checkpoints
                .facts
                .proposal
                .take()
                .map(|proposal| proposal.record.encode())
        };
        let judged = device
            .read(&space, |r| {
                let verdicts: Vec<String> = r
                    .log()
                    .unwrap()
                    .canonical()
                    .into_iter()
                    .map(|id| format!("{id:?} {:?}", r.status(&id)))
                    .collect();
                let roster: Vec<String> = r
                    .roster()
                    .members_in()
                    .map(|(member, state)| {
                        format!(
                            "{member:?} {:?} {:?} {:?}",
                            state.level, state.rank, state.seniority
                        )
                    })
                    .collect();
                (
                    verdicts,
                    roster,
                    format!("{:?}", r.policy()),
                    format!("{:?} {:?}", r.current(), r.grant_current()),
                    r.citable_heads(),
                )
            })
            .await
            .unwrap();
        let shows = text(&device, space, &doc).await;
        seen.push((record, judged, in_effect(&device, space).await, shows));
        drop(device);
    }
    super::READS_PAST_IN_WHOLE_VIEW.with(|flag| flag.set(false));
    assert!(seen[0].0.is_some());
    assert_eq!(seen[0].0, seen[1].0, "the next record");
    assert_eq!(
        seen[0].1, seen[1].1,
        "verdicts, roster, policy, keys, heads"
    );
    assert_eq!(seen[0].2, seen[1].2, "the checkpoint in effect");
    assert!(!seen[0].3.contains("dave"), "{}", seen[0].3);
    assert_eq!(seen[1].3, "0 dave z late");
}

/// Two compactions settle, one whose state holds Dave's unit and one whose
/// state leaves it out: while the state in use is the one without it, the
/// replica keeps the unit, though the other snapshot's cover names it and
/// its `excluded` does not.
#[tokio::test]
async fn a_unit_the_state_in_use_lacks_is_kept_whatever_another_snapshot_holds() {
    let mut lacked = 0;
    // Which of the two is in use falls by their IDs.
    for round in 0..64 {
        if lacked == 2 {
            break;
        }
        let clock = Arc::new(ManualClock::new(100, Some(1_800_000_000)));
        let platform = Platform::memory().with_clock(clock.clone() as Arc<dyn Clock>);
        let (alice, dave) = (stored(1, platform).await.0, device(4).await);
        let space = alice.create_space().await.unwrap();
        let doc = alice.new_document().unwrap();
        write(&alice, space, &doc, "0").await;
        grant(&alice, space, &dave, Level::Write).await;
        carry(&alice, &dave, space).await;
        write(&dave, space, &doc, " dave").await;
        carry(&dave, &alice, space).await;
        let daves = units_in(&alice, space, &dave, &doc).await;
        write(&alice, space, &doc, " a").await;
        for left_out in [round % 2 == 0, round % 2 == 1] {
            if left_out {
                crate::compaction::COMPACTED_WITHOUT
                    .with(|left| left.borrow_mut().extend(daves.iter().copied()));
            }
            alice.compact(space, doc.stream()).await.unwrap();
            crate::compaction::COMPACTED_WITHOUT.with(|left| left.borrow_mut().clear());
            write(&alice, space, &doc, " b").await;
        }
        durable(&alice, space).await;
        clock.advance(8 * 86_400);
        let collected = alice.collect(space).await.unwrap();
        let included = alice
            .read(&space, |r| {
                let runtime = r.stream(&doc.stream()).expect("the stream");
                runtime.base_cover().contains(&daves[0].0)
            })
            .await
            .unwrap();
        if !included {
            lacked += 1;
            assert!(
                !collected.contains(&daves[0]),
                "round {round}: the state in use lacks Dave's unit, and it was collected"
            );
        }
        assert!(text(&alice, space, &doc).await.contains("dave"));
    }
    assert!(lacked > 0, "no round used the state without Dave's unit");
}

/// Collects what `device`'s used snapshots let it, once it has seen them
/// and they have settled: its own events durable, a refresh, then a
/// week.
async fn collect_settled(
    device: &Engine,
    space: EventId,
    clock: &ManualClock,
) -> std::collections::BTreeSet<EventId> {
    durable(device, space).await;
    let mut collected = device.collect(space).await.unwrap();
    clock.advance(8 * 86_400);
    collected.extend(device.collect(space).await.unwrap());
    collected.into_iter().collect()
}

/// A compaction leaves Dave's unit out of its state, and the replica keeps
/// the unit. Alice then compacts as usual three times, collecting each
/// time: Dave's unit goes with the first state that includes it, and every
/// unit of the stream that the state in use includes is collected.
#[tokio::test]
async fn a_kept_unit_is_collected_once_the_state_in_use_includes_it() {
    let clock = Arc::new(ManualClock::new(100, Some(1_800_000_000)));
    let platform = Platform::memory().with_clock(clock.clone() as Arc<dyn Clock>);
    let (alice, dave) = (stored(1, platform).await.0, device(4).await);
    let space = alice.create_space().await.unwrap();
    let doc = alice.new_document().unwrap();
    // Granted first, so that no space event names a unit of the stream as
    // a parent, which would keep it.
    grant(&alice, space, &dave, Level::Write).await;
    write(&alice, space, &doc, "0").await;
    carry(&alice, &dave, space).await;
    write(&dave, space, &doc, " dave").await;
    carry(&dave, &alice, space).await;
    let daves = units_in(&alice, space, &dave, &doc).await;
    write(&alice, space, &doc, " a").await;
    let alices = units_in(&alice, space, &alice, &doc).await;
    crate::compaction::COMPACTED_WITHOUT
        .with(|left| left.borrow_mut().extend(daves.iter().copied()));
    alice.compact(space, doc.stream()).await.unwrap();
    crate::compaction::COMPACTED_WITHOUT.with(|left| left.borrow_mut().clear());
    let mut collected = collect_settled(&alice, space, &clock).await;
    assert!(!collected.contains(&daves[0]), "Dave's unit collected");
    assert!(collected.contains(&alices[0]), "Alice's first unit kept");
    for (n, words) in [" b", " c", " d"].into_iter().enumerate() {
        write(&alice, space, &doc, words).await;
        alice.compact(space, doc.stream()).await.unwrap();
        collected.extend(collect_settled(&alice, space, &clock).await);
        assert!(collected.contains(&daves[0]), "after compaction {}", n + 2);
    }
    let (included, held) = alice
        .read(&space, |r| {
            let included = r.stream(&doc.stream()).expect("the stream").base_cover();
            let log = r.log().expect("a log");
            let held: Vec<EventId> = log
                .events()
                .filter(|e| e.kind() == kind::UNIT && included.contains(&e.id().0))
                .map(|e| e.id())
                .collect();
            (included, held)
        })
        .await
        .unwrap();
    assert!(included.contains(&daves[0].0));
    let kept: Vec<&EventId> = held.iter().filter(|id| !collected.contains(id)).collect();
    assert_eq!(
        kept,
        Vec::<&EventId>::new(),
        "units the state in use includes"
    );
    assert_eq!(text(&alice, space, &doc).await, "0 dave a b c d");
}

/// Carol writes from before the first checkpoint; Alice, Carol or both
/// forget under it; Carol writes again, then stays, is lowered or is
/// removed; a second and a third checkpoint take effect. Her text stays at
/// Alice, at her own device and at a reader who keeps everything, which
/// reads every unit Alice holds as Alice does; and once Alice and Carol
/// are opened again, and once Alice forgets again.
#[tokio::test]
async fn a_writer_from_before_the_first_checkpoint_keeps_their_text_where_devices_forgot_under_it()
{
    for after in ["stays", "lowered", "removed"] {
        for (alice_forgets, carol_forgets) in [(false, true), (true, false), (true, true)] {
            let case =
                format!("Carol {after}, Alice forgets {alice_forgets}, Carol {carol_forgets}");
            let (alice, alice_at) = stored(1, Platform::memory()).await;
            let (carol, carol_at) = stored(3, Platform::memory()).await;
            let keeper = device(6).await;
            let space = alice.create_space().await.unwrap();
            let doc = alice.new_document().unwrap();
            write(&alice, space, &doc, "0").await;
            grant(&alice, space, &carol, Level::Write).await;
            grant(&alice, space, &keeper, Level::Read).await;
            both(&alice, &carol, space).await;
            write(&carol, space, &doc, " c0").await;
            both(&carol, &alice, space).await;
            let c1 = alice.propose_checkpoint(space).await.unwrap();
            both(&alice, &carol, space).await;
            write(&alice, space, &doc, " a1").await;
            both(&alice, &carol, space).await;
            carry(&alice, &keeper, space).await;
            assert_eq!(in_effect(&carol, space).await, Some(c1), "{case}");
            for (who, forgets) in [(&alice, alice_forgets), (&carol, carol_forgets)] {
                if forgets {
                    durable(who, space).await;
                    assert!(
                        who.forget_before_checkpoint(space).await.unwrap() > 0,
                        "{case}"
                    );
                }
            }
            write(&carol, space, &doc, " c1").await;
            both(&carol, &alice, space).await;
            let member = MemberRef::device(carol.device_id());
            match after {
                "lowered" => alice.set_level(space, member, Level::Read).await.unwrap(),
                "removed" => alice.remove(space, member).await.unwrap(),
                _ => EventId([0; 32]),
            };
            both(&alice, &carol, space).await;
            // A removed member reads nothing sealed after the removal.
            let carols = |at: &str| {
                if after == "removed" {
                    "0 c0 a1 c1".to_owned()
                } else {
                    at.to_owned()
                }
            };
            for expected in ["0 c0 a1 c1 z", "0 c0 a1 c1 z z"] {
                alice.acknowledge_checkpoint(space).await.unwrap();
                let c = alice.propose_checkpoint(space).await.unwrap();
                write(&alice, space, &doc, " z").await;
                both(&alice, &carol, space).await;
                carry(&alice, &keeper, space).await;
                for (who, at, wanted) in [
                    ("Alice", &alice, expected.to_owned()),
                    ("Carol", &carol, carols(expected)),
                    ("the reader", &keeper, expected.to_owned()),
                ] {
                    if who != "Carol" || after != "removed" {
                        assert_eq!(in_effect(at, space).await, Some(c), "{case} at {who}");
                    }
                    assert_eq!(text(at, space, &doc).await, wanted, "{case} at {who}");
                }
            }
            let held = units(&alice, space).await;
            assert_eq!(
                shown(&alice, space, &doc, &held).await,
                shown(&keeper, space, &doc, &held).await,
                "{case}"
            );
            drop((alice, carol));
            let (alice, carol) = (alice_at.open().await, carol_at.open().await);
            assert_eq!(text(&alice, space, &doc).await, "0 c0 a1 c1 z z", "{case}");
            assert_eq!(
                text(&carol, space, &doc).await,
                carols("0 c0 a1 c1 z z"),
                "{case}, Carol opened again"
            );
            durable(&alice, space).await;
            assert!(
                alice.forget_before_checkpoint(space).await.unwrap() > 0,
                "{case}"
            );
            assert_eq!(text(&alice, space, &doc).await, "0 c0 a1 c1 z z", "{case}");
            assert_eq!(none_refused(&alice, space).await, Vec::new(), "{case}");
        }
    }
}

/// Dave, a guest granted between the two checkpoints whose session runs
/// out, writes before it does; his administrator removes him once it has.
/// His text stays at Alice and Carol once the second checkpoint takes
/// effect, attributed to him.
#[cfg(feature = "ext-guests")]
#[tokio::test]
async fn a_guest_whose_session_ran_out_between_two_checkpoints_keeps_their_text() {
    const NOW: u64 = 1_800_000_000;
    let clock = Arc::new(ManualClock::new(100, Some(NOW)));
    let platform = Platform::memory().with_clock(clock.clone() as Arc<dyn Clock>);
    let w = world_of(stored(1, platform.clone()).await.0).await;
    let dave = stored(
        4,
        Platform::memory().with_clock(clock.clone() as Arc<dyn Clock>),
    )
    .await
    .0;
    let mut preset = frasil_space::ext_guests::Preset::new(Level::Write, [5; 16]);
    preset.history = HistoryMode::WithHistory;
    preset.via = Via::Code;
    preset.expires_at = Some(NOW + 3_600);
    w.alice
        .grant_guest(w.space, dave.public_keys().clone(), &preset)
        .await
        .unwrap();
    carry(&w.alice, &dave, w.space).await;
    write(&dave, w.space, &w.doc, " D").await;
    carry(&dave, &w.alice, w.space).await;
    // Past the session's end and the clocks' allowed skew.
    clock.advance(3_700);
    clock.set_wall(Some(NOW + 3_700));
    let late = dave
        .edit_document(w.space, &w.doc, |d| {
            d.get_text("body").insert(0, "late ").unwrap();
        })
        .await;
    assert_eq!(late.unwrap_err(), crate::Error::Class("SessionEnded"));
    assert!(
        w.alice
            .act_on_leave_requests(w.space)
            .await
            .unwrap()
            .is_some()
    );
    let member = MemberRef::device(dave.device_id());
    assert!(
        !w.alice
            .read(&w.space, |r| r.roster().is_in(&member))
            .await
            .unwrap()
    );
    both(&w.alice, &w.carol, w.space).await;
    assert_eq!(text(&w.alice, w.space, &w.doc).await, "0 D");
    next_checkpoint(&w, &[]).await;
    let theirs = units_of(&w.alice, w.space, &dave).await;
    assert!(!theirs.is_empty());
    for (who, at) in [("Alice", &w.alice), ("Carol", &w.carol)] {
        assert_eq!(text(at, w.space, &w.doc).await, "0 D z", "at {who}");
        assert_eq!(none_refused(at, w.space).await, Vec::new(), "at {who}");
        for unit in &theirs {
            assert!(attributed_to(at, w.space, *unit, member).await, "at {who}");
        }
    }
}

/// A carve-out N of Alice's space P, which Alice alone administers, and
/// its first checkpoint. After it, Frank is granted `write` in P, by which
/// he reaches N, and writes in N's document, and Dave is admitted to N as
/// its guest, from now on. Once N's second checkpoint takes effect at
/// Alice, who keeps everything, Frank's text stays there, attributed to
/// him through P, and Dave holds it too.
#[cfg(all(feature = "ext-guests", feature = "ext-restricted-spaces"))]
#[tokio::test]
async fn a_writer_reaching_a_carve_out_through_its_parent_after_its_checkpoint_keeps_their_text() {
    let (alice, frank, dave) = (device(1).await, device(6).await, device(4).await);
    let p = alice.create_space().await.unwrap();
    let doc = alice.new_document().unwrap();
    write(&alice, p, &doc, "0").await;
    let made = alice.create_carve_out(p, doc.stream()).await.unwrap();
    let (n, note) = (made.space, made.opening);
    assert_eq!(text(&alice, n, &note).await, "0");
    let c1 = alice.propose_checkpoint(n).await.unwrap();
    assert_eq!(in_effect(&alice, n).await, Some(c1));

    grant(&alice, p, &frank, Level::Write).await;
    carry(&alice, &frank, p).await;
    carry(&alice, &frank, n).await;
    write(&frank, n, &note, " F").await;
    carry(&frank, &alice, n).await;
    assert_eq!(text(&alice, n, &note).await, "0 F");

    let mut preset = frasil_space::ext_guests::Preset::new(Level::Write, [7; 16]);
    preset.history = HistoryMode::FromNowOn;
    preset.via = Via::Code;
    let admitting = alice
        .grant_guest(n, dave.public_keys().clone(), &preset)
        .await
        .unwrap();
    let snapshot = alice.newcomer_snapshot(&n, admitting).await.unwrap();
    dave.adopt_snapshot(n, &snapshot.signed, snapshot.parts())
        .await
        .unwrap();
    carry(&alice, &dave, n).await;
    assert_eq!(text(&dave, n, &note).await, "0 F");

    alice.acknowledge_checkpoint(n).await.unwrap();
    let c2 = alice.propose_checkpoint(n).await.unwrap();
    write(&alice, n, &note, " z").await;
    carry(&alice, &dave, n).await;
    assert_eq!(in_effect(&alice, n).await, Some(c2));
    assert_eq!(text(&alice, n, &note).await, "0 F z");
    assert_eq!(none_refused(&alice, n).await, Vec::new());
    let franks = units_of(&alice, n, &frank).await;
    assert!(!franks.is_empty());
    for unit in &franks {
        assert!(
            attributed_to(&alice, n, *unit, MemberRef::space(p.0)).await,
            "{unit:?}"
        );
    }
    assert!(text(&dave, n, &note).await.starts_with("0 F"));
}

/// Alice, at the top rank, and Bob, administering at rank 100, have a
/// first checkpoint in effect, and Dave, granted after it, writes. Apart,
/// Alice lowers Bob and checkpoints alone; Bob checkpoints, and Rex, the
/// recovery member, marks Alice dormant after it. Each device reads
/// Dave's text under its own checkpoint. Once they meet, every device
/// keeps the checkpoint with the smaller ID, and the one whose checkpoint
/// lost shows Dave's text as the others do.
#[tokio::test]
async fn text_read_under_a_checkpoint_that_loses_to_a_rival_stays() {
    let (alice, bob, rex, dave) = (
        device(1).await,
        device(2).await,
        device(3).await,
        device(4).await,
    );
    let space = alice.create_space().await.unwrap();
    let doc = alice.new_document().unwrap();
    write(&alice, space, &doc, "0").await;
    alice
        .grant_device_at(
            space,
            bob.public_keys().clone(),
            Level::Administer,
            Some(100),
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    grant(&alice, space, &rex, Level::Write).await;
    alice
        .make_recovery_member(space, MemberRef::device(rex.device_id()))
        .await
        .unwrap();
    let all = [&alice, &bob, &rex];
    let exchange = async |devices: &[&Engine]| {
        for _ in 0..2 {
            for from in devices {
                for to in devices {
                    if from.device_id() != to.device_id() {
                        carry(from, to, space).await;
                    }
                }
            }
        }
    };
    exchange(&all).await;
    let c1 = alice.propose_checkpoint(space).await.unwrap();
    exchange(&all).await;
    write(&bob, space, &doc, " b").await;
    exchange(&all).await;
    for at in all {
        assert_eq!(in_effect(at, space).await, Some(c1));
    }
    grant(&alice, space, &dave, Level::Write).await;
    carry(&alice, &dave, space).await;
    write(&dave, space, &doc, " dave").await;
    carry(&dave, &alice, space).await;
    exchange(&all).await;
    for at in all {
        alice.acknowledge_checkpoint(space).await.ok();
        at.acknowledge_checkpoint(space).await.ok();
    }
    exchange(&all).await;
    let before = text(&alice, space, &doc).await;
    assert_eq!(before, "0 b dave");

    alice
        .set_level(space, MemberRef::device(bob.device_id()), Level::Write)
        .await
        .unwrap();
    let a = alice.propose_checkpoint(space).await.unwrap();
    assert_eq!(in_effect(&alice, space).await, Some(a));
    assert_eq!(text(&alice, space, &doc).await, before, "under Alice's");
    let b = bob.propose_checkpoint(space).await.unwrap();
    carry(&bob, &rex, space).await;
    rex.set_dormant(space, MemberRef::device(alice.device_id()), true)
        .await
        .unwrap();
    carry(&rex, &bob, space).await;
    assert_eq!(in_effect(&bob, space).await, Some(b));
    assert_eq!(text(&bob, space, &doc).await, before, "under Bob's");
    assert_ne!(a, b);
    let smaller = a.min(b);

    for at in all {
        durable(at, space).await;
    }
    exchange(&all).await;
    carry(&alice, &dave, space).await;
    for (who, at) in [
        ("Alice", &alice),
        ("Bob", &bob),
        ("Rex", &rex),
        ("Dave", &dave),
    ] {
        assert_eq!(in_effect(at, space).await, Some(smaller), "at {who}");
        assert_eq!(text(at, space, &doc).await, before, "at {who}");
        assert_eq!(none_refused(at, space).await, Vec::new(), "at {who}");
    }
    write(&dave, space, &doc, " late").await;
    carry(&dave, &alice, space).await;
    exchange(&all).await;
    for at in all {
        assert_eq!(text(at, space, &doc).await, format!("{before} late"));
    }
}

/// A unit late by the checkpoint a replica forgot under, written beside
/// that checkpoint's proposal, is no unit of its past: the record does not
/// place it, so it is late, not forgotten, while a kept unit the record
/// places is forgotten (roster.md, 3.15.6). A valid snapshot whose state
/// includes the late unit stands for nothing at that replica, after the
/// forget and after it opens again (units.md, 3.6 "Using"). Bob compacts
/// while Alice's checkpoint waits for his vote, with his edit made beside
/// her proposal in his state; his vote makes that edit late.
#[tokio::test]
async fn a_late_unit_the_kept_checkpoint_does_not_place_still_counts_inside_a_snapshot() {
    let (alice, at) = stored(1, Platform::memory()).await;
    let bob = device(2).await;
    let keeper = device(4).await;
    let space = alice.create_space().await.unwrap();
    grant(&alice, space, &bob, Level::Administer).await;
    grant(&alice, space, &keeper, Level::Write).await;
    let doc = alice.new_document().unwrap();
    write(&alice, space, &doc, "0").await;
    let placed = units_in(&alice, space, &alice, &doc).await[0];
    both(&alice, &bob, space).await;
    both(&alice, &keeper, space).await;
    bob.enrol(&space).await.unwrap();
    both(&bob, &alice, space).await;
    write(&bob, space, &doc, " late").await;
    let late = units_in(&bob, space, &bob, &doc).await[0];
    alice.propose_checkpoint(space).await.unwrap();
    write(&alice, space, &doc, " a").await;
    carry(&alice, &bob, space).await;
    let snapshot = bob.compact(space, doc.stream()).await.unwrap();
    bob.acknowledge_checkpoint(space).await.unwrap();
    both(&bob, &alice, space).await;
    both(&bob, &keeper, space).await;
    assert!(in_effect(&alice, space).await.is_some());
    assert_eq!(text(&alice, space, &doc).await, "0 a");
    durable(&alice, space).await;
    assert!(alice.forget_before_checkpoint(space).await.unwrap() > 0);
    let counted = |device: Engine| async move {
        let judged = device
            .read(&space, move |r| {
                let log = r.log().expect("a log");
                (
                    log.contains(placed) && r.in_forgotten_past(log, &placed),
                    r.in_forgotten_past(log, &late),
                    r.snapshots_with_a_refused_unit().contains(&snapshot),
                )
            })
            .await
            .unwrap();
        (device, judged)
    };
    let (alice, judged) = counted(alice).await;
    assert_eq!(judged, (true, false, true), "after the forget");
    drop(alice);
    let (alice, judged) = counted(at.open().await).await;
    assert_eq!(judged, (true, false, true), "opened again");
    assert_eq!(text(&alice, space, &doc).await, "0 a");
}
