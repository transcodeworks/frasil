//! A writer's own edits that wait on a refused or late unit wait for it
//! while its author can still re-submit it, and are reported waiting; once
//! it cannot return they are written again, once, and read once whether or
//! not the refused unit's operations return later (adapter-loro.md, 3.3
//! Merge and rebuild, "Written again").
#![cfg(feature = "adapter-loro")]

use frasil::CheckpointPolicy;
use frasil::Effect;
use frasil::advanced::{AdapterRegistry, Engine, Platform};
use frasil_events::{EventId, kind};
use frasil_space::{HistoryMode, Level, MemberRef, Via};
use frasil_units::stream::Opening;

type Kept = (Platform, Vec<u8>);

async fn device(key: u8, forget: bool) -> (Engine, Kept) {
    let platform = Platform::memory();
    let (engine, sealed) = Engine::create(
        platform.clone(),
        &[key; 32],
        AdapterRegistry::with_builtins(),
    )
    .await
    .expect("a device");
    engine.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(forget));
    (engine, (platform, sealed.to_vec()))
}

async fn carry(from: &Engine, to: &Engine, space: EventId) {
    to.follow(space).await;
    let _ = to.ingest(space, from.events(&space).await).await;
    for locator in to.missing_objects(&space).await {
        if let Some(object) = from.stored_object(&space, &locator).await {
            let _ = to.receive_object(space, &locator, &object).await;
        }
    }
}

async fn sync(all: &[&Engine], space: EventId) {
    for from in all {
        for to in all {
            if !std::ptr::eq(*from, *to) {
                carry(from, to, space).await;
            }
        }
    }
}

/// Sync and upkeep at every device, until nothing more moves.
async fn settle(all: &[&Engine], space: EventId) {
    for _ in 0..3 {
        sync(all, space).await;
        for at in all {
            let _ = at.maintain_checkpoints(space).await;
        }
    }
    sync(all, space).await;
}

async fn write(device: &Engine, space: EventId, doc: &Opening, text: &str) {
    device
        .edit_document(space, doc, |doc| {
            let body = doc.get_text("body");
            body.insert(body.len_unicode(), text).unwrap();
        })
        .await
        .expect("written");
}

async fn text(device: &Engine, space: EventId, doc: &Opening) -> String {
    device
        .document(&space, &doc.stream())
        .await
        .expect("the document")
        .get_text("body")
        .to_string()
}

/// The letters of a text, sorted: where a text written again lands
/// among the others is Loro's order of concurrent insertions.
fn letters(text: &str) -> String {
    let mut letters: Vec<char> = text.chars().collect();
    letters.sort_unstable();
    letters.into_iter().collect()
}

async fn units(device: &Engine, space: EventId) -> usize {
    device
        .events(&space)
        .await
        .iter()
        .filter_map(|signed| frasil_events::decode(signed).ok())
        .filter(|event| event.kind() == kind::UNIT)
        .count()
}

struct Scene {
    alice: Engine,
    alices: Kept,
    carol: Engine,
    dave: Engine,
    erin: Engine,
    space: EventId,
    doc: Opening,
}

/// Alice founds; Carol administers; Dave and Erin write. The document
/// reads "a" at everyone.
async fn scene() -> Scene {
    scene_of(false).await
}

/// [`scene`], with devices that forget what came before a checkpoint in
/// effect when `forget` is set.
async fn scene_of(forget: bool) -> Scene {
    let (alice, alices) = device(1, forget).await;
    let (carol, _) = device(3, forget).await;
    let (dave, _) = device(4, forget).await;
    let (erin, _) = device(5, forget).await;
    let space = alice.create_space().await.unwrap();
    alice
        .grant_administrator(
            space,
            carol.public_keys().clone(),
            50,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    for writer in [&dave, &erin] {
        alice
            .grant_device(
                space,
                writer.public_keys().clone(),
                Level::Write,
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
    }
    let doc = alice.new_document().unwrap();
    write(&alice, space, &doc, "a").await;
    for other in [&carol, &dave, &erin] {
        carry(&alice, other, space).await;
    }
    let _ = carol.enrol(&space).await;
    sync(&[&alice, &carol, &dave, &erin], space).await;
    Scene {
        alice,
        alices,
        carol,
        dave,
        erin,
        space,
        doc,
    }
}

/// Alice proposes a checkpoint; Erin, who does not hold it, writes "e";
/// Alice takes it and writes "y" after it, and Dave "d" after both. Then
/// the checkpoint takes effect while Erin is away: her unit is late.
async fn text_over_a_late_unit(s: &Scene) {
    let c = s.alice.propose_checkpoint(s.space).await.unwrap();
    write(&s.erin, s.space, &s.doc, "e").await;
    carry(&s.erin, &s.alice, s.space).await;
    write(&s.alice, s.space, &s.doc, "y").await;
    carry(&s.alice, &s.dave, s.space).await;
    write(&s.dave, s.space, &s.doc, "d").await;
    assert_eq!(text(&s.dave, s.space, &s.doc).await, "aeyd");
    settle(&[&s.alice, &s.carol, &s.dave], s.space).await;
    let status = s.alice.checkpoint_status(&s.space).await.unwrap();
    assert_eq!(
        status.in_effect.map(|id| *id.as_bytes()),
        Some(c.0),
        "the checkpoint is in effect"
    );
}

/// The units of the document that its history reports waiting.
async fn waiting(device: &Engine, space: EventId, doc: &Opening) -> usize {
    device
        .stream_history(space, doc.stream())
        .await
        .expect("a history")
        .iter()
        .filter(|change| change.effect == Effect::Waiting("LoroDependsOnRefused"))
        .count()
}

async fn grant_again(by: &Engine, s: &Scene, who: &Engine) {
    by.grant_device(
        s.space,
        who.public_keys().clone(),
        Level::Write,
        HistoryMode::WithHistory,
        Via::Code,
    )
    .await
    .unwrap();
}

async fn remove_erin(s: &Scene) {
    s.alice
        .remove(s.space, MemberRef::device(s.erin.device_id()))
        .await
        .unwrap();
}

#[tokio::test]
async fn text_over_a_late_unit_waits_while_its_author_may_return() {
    let s = scene().await;
    text_over_a_late_unit(&s).await;
    // Erin is away and still writes: what Alice and Dave wrote over her
    // text waits for it, reported so, and nothing is written again.
    let here = [&s.alice, &s.carol, &s.dave];
    let before = units(&s.alice, s.space).await;
    for at in here {
        let work = at.maintain_checkpoints(s.space).await.unwrap();
        assert!(work.written_again.is_empty(), "{:?}", work.written_again);
        assert_eq!(text(at, s.space, &s.doc).await, "a");
        assert_eq!(waiting(at, s.space, &s.doc).await, 2);
    }
    settle(&here, s.space).await;
    assert_eq!(units(&s.alice, s.space).await, before);
    // Erin comes back and re-submits: every text reads once, where it
    // was written.
    settle(&[&s.alice, &s.carol, &s.dave, &s.erin], s.space).await;
    for at in [&s.alice, &s.carol, &s.dave, &s.erin] {
        assert_eq!(text(at, s.space, &s.doc).await, "aeyd");
        assert_eq!(waiting(at, s.space, &s.doc).await, 0);
    }
}

#[tokio::test]
async fn text_over_a_late_unit_is_written_again_once_its_author_is_removed() {
    let s = scene().await;
    text_over_a_late_unit(&s).await;
    let here = [&s.alice, &s.carol, &s.dave];
    for at in here {
        assert_eq!(text(at, s.space, &s.doc).await, "a");
    }
    remove_erin(&s).await;
    settle(&here, s.space).await;
    for at in here {
        assert_eq!(letters(&text(at, s.space, &s.doc).await), "ady");
    }
    // Erin is granted again and re-submits: her text returns, and what
    // was written again reads once.
    grant_again(&s.alice, &s, &s.erin).await;
    settle(&[&s.alice, &s.carol, &s.dave, &s.erin], s.space).await;
    for at in [&s.alice, &s.carol, &s.dave, &s.erin] {
        assert_eq!(letters(&text(at, s.space, &s.doc).await), "adey");
    }
}

/// The effects the history gives the units with these IDs, in its order.
async fn effects_of(
    device: &Engine,
    space: EventId,
    doc: &Opening,
    ids: &[EventId],
) -> Vec<Effect> {
    device
        .stream_history(space, doc.stream())
        .await
        .expect("a history")
        .iter()
        .filter(|change| ids.iter().any(|id| change.id.as_bytes() == &id.0))
        .map(|change| change.effect)
        .collect()
}

#[tokio::test]
async fn the_history_reports_edits_written_again_and_their_withdrawal_waiting() {
    let s = scene().await;
    text_over_a_late_unit(&s).await;
    let here = [&s.alice, &s.carol, &s.dave];
    let old: Vec<EventId> = s
        .alice
        .stream_history(s.space, s.doc.stream())
        .await
        .expect("a history")
        .iter()
        .filter(|change| change.effect == Effect::Waiting("LoroDependsOnRefused"))
        .map(|change| EventId(*change.id.as_bytes()))
        .collect();
    assert_eq!(old.len(), 2, "Alice's \"y\" and Dave's \"d\" wait");
    remove_erin(&s).await;
    sync(&here, s.space).await;
    // Alice and Dave each write a withdrawal of their waiting edit, then
    // the edit again.
    let mut withdrawals = Vec::new();
    let mut changes = Vec::new();
    for writer in [&s.alice, &s.dave] {
        let work = writer.maintain_checkpoints(s.space).await.unwrap();
        let [withdrawal, change] = work.written_again[..] else {
            panic!("a withdrawal and a change: {:?}", work.written_again);
        };
        withdrawals.push(withdrawal);
        changes.push(change);
    }
    settle(&here, s.space).await;
    let waiting_edit = Effect::Waiting("LoroDependsOnRefused");
    for at in here {
        assert_eq!(letters(&text(at, s.space, &s.doc).await), "ady");
        // The text of the old edits is in the document, under the
        // changes written again; the old edits and their withdrawals
        // stay out of it, and are reported waiting, as an edit that
        // still waits is.
        assert_eq!(
            effects_of(at, s.space, &s.doc, &changes).await,
            [Effect::Applied, Effect::Applied]
        );
        assert_eq!(
            effects_of(at, s.space, &s.doc, &old).await,
            [waiting_edit, waiting_edit]
        );
        assert_eq!(
            effects_of(at, s.space, &s.doc, &withdrawals).await,
            [waiting_edit, waiting_edit]
        );
        assert_eq!(waiting(at, s.space, &s.doc).await, 4);
    }
    // Erin is granted again and re-submits: the old edits and their
    // withdrawals apply with her text.
    grant_again(&s.alice, &s, &s.erin).await;
    let all = [&s.alice, &s.carol, &s.dave, &s.erin];
    settle(&all, s.space).await;
    for at in all {
        assert_eq!(letters(&text(at, s.space, &s.doc).await), "adey");
        assert_eq!(waiting(at, s.space, &s.doc).await, 0);
    }
}

#[tokio::test]
async fn text_over_a_late_unit_is_written_again_once_its_author_reads_only() {
    let s = scene().await;
    text_over_a_late_unit(&s).await;
    let here = [&s.alice, &s.carol, &s.dave];
    for at in here {
        assert_eq!(text(at, s.space, &s.doc).await, "a");
    }
    s.alice
        .set_level(s.space, MemberRef::device(s.erin.device_id()), Level::Read)
        .await
        .unwrap();
    settle(&here, s.space).await;
    for at in here {
        assert_eq!(letters(&text(at, s.space, &s.doc).await), "ady");
    }
    // Erin writes again, comes back and re-submits: each text reads once.
    s.alice
        .set_level(s.space, MemberRef::device(s.erin.device_id()), Level::Write)
        .await
        .unwrap();
    settle(&[&s.alice, &s.carol, &s.dave, &s.erin], s.space).await;
    for at in [&s.alice, &s.carol, &s.dave, &s.erin] {
        assert_eq!(letters(&text(at, s.space, &s.doc).await), "adey");
    }
}

/// An edit made over two late units waits while both may return, and is
/// written again once one cannot: it would never be placed.
#[tokio::test]
async fn text_over_two_late_units_is_written_again_once_one_cannot_return() {
    let s = scene().await;
    let c = s.alice.propose_checkpoint(s.space).await.unwrap();
    write(&s.dave, s.space, &s.doc, "d").await;
    write(&s.erin, s.space, &s.doc, "e").await;
    carry(&s.dave, &s.alice, s.space).await;
    carry(&s.erin, &s.alice, s.space).await;
    write(&s.alice, s.space, &s.doc, "y").await;
    let here = [&s.alice, &s.carol];
    settle(&here, s.space).await;
    let status = s.alice.checkpoint_status(&s.space).await.unwrap();
    assert_eq!(status.in_effect.map(|id| *id.as_bytes()), Some(c.0));
    assert_eq!(text(&s.alice, s.space, &s.doc).await, "a");
    remove_erin(&s).await;
    settle(&here, s.space).await;
    assert_eq!(text(&s.alice, s.space, &s.doc).await, "ay");
    // Dave comes back and re-submits: Alice's waiting edit still waits on
    // Erin's, so her text reads once.
    settle(&[&s.alice, &s.carol, &s.dave], s.space).await;
    for at in [&s.alice, &s.carol, &s.dave] {
        assert_eq!(letters(&text(at, s.space, &s.doc).await), "ady");
    }
    grant_again(&s.alice, &s, &s.erin).await;
    settle(&[&s.alice, &s.carol, &s.dave, &s.erin], s.space).await;
    for at in [&s.alice, &s.carol, &s.dave, &s.erin] {
        assert_eq!(letters(&text(at, s.space, &s.doc).await), "adey");
    }
}

#[tokio::test]
async fn text_over_a_late_unit_of_a_removed_member_is_written_again_where_devices_forget() {
    let s = scene_of(true).await;
    let c = s.alice.propose_checkpoint(s.space).await.unwrap();
    write(&s.erin, s.space, &s.doc, "e").await;
    carry(&s.erin, &s.alice, s.space).await;
    write(&s.alice, s.space, &s.doc, "y").await;
    carry(&s.alice, &s.dave, s.space).await;
    write(&s.dave, s.space, &s.doc, "d").await;
    remove_erin(&s).await;
    let here = [&s.alice, &s.carol, &s.dave];
    settle(&here, s.space).await;
    let status = s.alice.checkpoint_status(&s.space).await.unwrap();
    assert_eq!(status.in_effect.map(|id| *id.as_bytes()), Some(c.0));
    for at in here {
        assert_eq!(letters(&text(at, s.space, &s.doc).await), "ady");
    }
}

#[tokio::test]
async fn text_over_a_late_unit_of_a_removed_member_stays() {
    let s = scene().await;
    let c = s.alice.propose_checkpoint(s.space).await.unwrap();
    write(&s.erin, s.space, &s.doc, "e").await;
    carry(&s.erin, &s.alice, s.space).await;
    write(&s.alice, s.space, &s.doc, "y").await;
    remove_erin(&s).await;
    settle(&[&s.alice, &s.carol, &s.dave], s.space).await;
    let status = s.alice.checkpoint_status(&s.space).await.unwrap();
    assert_eq!(status.in_effect.map(|id| *id.as_bytes()), Some(c.0));
    for at in [&s.alice, &s.carol, &s.dave] {
        assert_eq!(text(at, s.space, &s.doc).await, "ay");
    }
    // The edit is written again once: neither further upkeep nor opening
    // the device again writes another unit.
    let before = units(&s.alice, s.space).await;
    settle(&[&s.alice, &s.carol, &s.dave], s.space).await;
    assert_eq!(units(&s.alice, s.space).await, before);
    let (platform, sealed) = &s.alices;
    let alice = Engine::open(
        platform.clone(),
        sealed,
        &[1; 32],
        AdapterRegistry::with_builtins(),
    )
    .await
    .unwrap();
    alice.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
    let work = alice.maintain_checkpoints(s.space).await.unwrap();
    assert!(work.written_again.is_empty(), "{:?}", work.written_again);
    assert_eq!(units(&alice, s.space).await, before);
    assert_eq!(text(&alice, s.space, &s.doc).await, "ay");
    // Erin is granted again and re-submits: her text returns, and Alice's
    // reads once.
    alice
        .grant_device(
            s.space,
            s.erin.public_keys().clone(),
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    settle(&[&alice, &s.carol, &s.dave, &s.erin], s.space).await;
    for at in [&alice, &s.carol, &s.dave, &s.erin] {
        assert_eq!(letters(&text(at, s.space, &s.doc).await), "aey");
    }
}

#[tokio::test]
async fn text_over_a_unit_refused_by_a_removal_stays_and_reads_once_after_a_grant() {
    let s = scene().await;
    // Alice removes Erin without holding "e"; Dave, who holds it and not
    // the removal, writes after it.
    write(&s.erin, s.space, &s.doc, "e").await;
    carry(&s.erin, &s.dave, s.space).await;
    write(&s.dave, s.space, &s.doc, "d").await;
    remove_erin(&s).await;
    carry(&s.erin, &s.alice, s.space).await;
    settle(&[&s.alice, &s.carol, &s.dave], s.space).await;
    for at in [&s.alice, &s.carol, &s.dave] {
        assert_eq!(text(at, s.space, &s.doc).await, "ad");
    }
    grant_again(&s.alice, &s, &s.erin).await;
    settle(&[&s.alice, &s.carol, &s.dave, &s.erin], s.space).await;
    for at in [&s.alice, &s.carol, &s.dave, &s.erin] {
        assert_eq!(letters(&text(at, s.space, &s.doc).await), "ade");
    }
}

/// A removal that a concurrent removal of its author voids: the unit it
/// refused returns after what rested on it was written again, and each
/// text reads once.
#[tokio::test]
async fn text_over_a_refusal_later_voided_reads_once() {
    let s = scene().await;
    write(&s.erin, s.space, &s.doc, "e").await;
    carry(&s.erin, &s.dave, s.space).await;
    write(&s.dave, s.space, &s.doc, "d").await;
    // Carol removes Erin without holding "e"; Dave takes the removal and
    // writes "d" again.
    s.carol
        .remove(s.space, MemberRef::device(s.erin.device_id()))
        .await
        .unwrap();
    carry(&s.carol, &s.dave, s.space).await;
    let work = s.dave.maintain_checkpoints(s.space).await.unwrap();
    assert!(!work.written_again.is_empty());
    assert_eq!(text(&s.dave, s.space, &s.doc).await, "ad");
    // Alice, holding neither, removes Carol: Carol's removal of Erin is
    // void, and "e" with it returns.
    s.alice
        .remove(s.space, MemberRef::device(s.carol.device_id()))
        .await
        .unwrap();
    settle(&[&s.alice, &s.carol, &s.dave, &s.erin], s.space).await;
    for at in [&s.alice, &s.dave, &s.erin] {
        assert_eq!(letters(&text(at, s.space, &s.doc).await), "ade");
    }
}

/// Many edits over a unit that cannot return are written again in two
/// units: one withdrawal for those that wait on the same refused unit, and
/// the replays.
#[tokio::test]
async fn many_edits_over_a_late_unit_are_written_again_in_two_units() {
    let s = scene().await;
    let c = s.alice.propose_checkpoint(s.space).await.unwrap();
    write(&s.erin, s.space, &s.doc, "e").await;
    carry(&s.erin, &s.alice, s.space).await;
    for _ in 0..20 {
        write(&s.alice, s.space, &s.doc, "y").await;
    }
    remove_erin(&s).await;
    let here = [&s.alice, &s.carol];
    sync(&here, s.space).await;
    let _ = s.carol.maintain_checkpoints(s.space).await;
    sync(&here, s.space).await;
    let status = s.alice.checkpoint_status(&s.space).await.unwrap();
    assert_eq!(status.in_effect.map(|id| *id.as_bytes()), Some(c.0));
    let work = s.alice.maintain_checkpoints(s.space).await.unwrap();
    assert_eq!(work.written_again.len(), 2, "{:?}", work.written_again);
    settle(&here, s.space).await;
    for at in here {
        assert_eq!(
            text(at, s.space, &s.doc).await,
            format!("a{}", "y".repeat(20))
        );
    }
    grant_again(&s.alice, &s, &s.erin).await;
    settle(&[&s.alice, &s.carol, &s.erin], s.space).await;
    for at in [&s.alice, &s.carol, &s.erin] {
        let text = text(at, s.space, &s.doc).await;
        assert_eq!(text.matches('y').count(), 20, "{text:?}");
        assert_eq!(letters(&text).replace('y', ""), "ae", "{text:?}");
    }
}

/// A writer's edits made one after another over a late unit are written
/// again in the order they were written: its own text keeps its order.
#[tokio::test]
async fn a_writers_edits_over_a_late_unit_keep_their_order() {
    let s = scene().await;
    let c = s.alice.propose_checkpoint(s.space).await.unwrap();
    write(&s.erin, s.space, &s.doc, "e").await;
    carry(&s.erin, &s.alice, s.space).await;
    for letter in ["1", "2", "3", "4"] {
        write(&s.alice, s.space, &s.doc, letter).await;
    }
    assert_eq!(text(&s.alice, s.space, &s.doc).await, "ae1234");
    remove_erin(&s).await;
    settle(&[&s.alice, &s.carol, &s.dave], s.space).await;
    let status = s.alice.checkpoint_status(&s.space).await.unwrap();
    assert_eq!(status.in_effect.map(|id| *id.as_bytes()), Some(c.0));
    for at in [&s.alice, &s.carol, &s.dave] {
        assert_eq!(text(at, s.space, &s.doc).await, "a1234");
    }
    grant_again(&s.alice, &s, &s.erin).await;
    settle(&[&s.alice, &s.carol, &s.dave, &s.erin], s.space).await;
    for at in [&s.alice, &s.carol, &s.dave, &s.erin] {
        let text = text(at, s.space, &s.doc).await;
        assert_eq!(letters(&text), "1234ae", "{text:?}");
        assert!(text.contains("1234"), "{text:?}");
    }
}

/// A change of several kinds over a late unit: what it inserted is withdrawn
/// and written again, and reads once when the late unit returns.
#[tokio::test]
async fn a_change_of_several_kinds_is_written_again_and_reads_once() {
    let s = scene().await;
    let c = s.alice.propose_checkpoint(s.space).await.unwrap();
    write(&s.erin, s.space, &s.doc, "e").await;
    carry(&s.erin, &s.alice, s.space).await;
    s.alice
        .edit_document(s.space, &s.doc, |doc| {
            let body = doc.get_text("body");
            body.insert(body.len_unicode(), "y").unwrap();
            doc.get_list("items").insert(0, "one").unwrap();
            doc.get_map("meta").insert("title", "t").unwrap();
            doc.get_counter("count").increment(2.0).unwrap();
            let tree = doc.get_tree("outline");
            tree.create(None).unwrap();
        })
        .await
        .unwrap();
    remove_erin(&s).await;
    settle(&[&s.alice, &s.carol, &s.dave], s.space).await;
    let status = s.alice.checkpoint_status(&s.space).await.unwrap();
    assert_eq!(status.in_effect.map(|id| *id.as_bytes()), Some(c.0));
    let read = |doc: &frasil::loro::LoroDoc| {
        (
            letters(&doc.get_text("body").to_string()),
            doc.get_list("items").len(),
            doc.get_map("meta").get("title").is_some(),
            doc.get_counter("count").get_value(),
            doc.get_tree("outline").roots().len(),
        )
    };
    for at in [&s.alice, &s.carol, &s.dave] {
        let doc = at.document(&s.space, &s.doc.stream()).await.unwrap();
        assert_eq!(read(&doc), ("ay".to_string(), 1, true, 2.0, 1));
    }
    grant_again(&s.alice, &s, &s.erin).await;
    settle(&[&s.alice, &s.carol, &s.dave, &s.erin], s.space).await;
    for at in [&s.alice, &s.carol, &s.dave, &s.erin] {
        let doc = at.document(&s.space, &s.doc.stream()).await.unwrap();
        assert_eq!(read(&doc), ("aey".to_string(), 1, true, 2.0, 1));
    }
}

/// The items of the movable list "order", as text.
fn order(doc: &frasil::loro::LoroDoc) -> Vec<String> {
    doc.get_movable_list("order")
        .to_vec()
        .into_iter()
        .map(|value| {
            value
                .into_string()
                .map(|text| text.to_string())
                .unwrap_or_default()
        })
        .collect()
}

/// A movable list's item that a waiting edit set is not one it inserted:
/// the withdrawal leaves it, and the list keeps it when the late unit
/// returns.
#[tokio::test]
async fn an_item_a_waiting_edit_set_stays_when_the_late_unit_returns() {
    let s = scene().await;
    s.alice
        .edit_document(s.space, &s.doc, |doc| {
            let order = doc.get_movable_list("order");
            for item in ["p", "q", "r"] {
                order.push(item).unwrap();
            }
        })
        .await
        .unwrap();
    sync(&[&s.alice, &s.carol, &s.dave, &s.erin], s.space).await;
    let c = s.alice.propose_checkpoint(s.space).await.unwrap();
    write(&s.erin, s.space, &s.doc, "e").await;
    carry(&s.erin, &s.alice, s.space).await;
    s.alice
        .edit_document(s.space, &s.doc, |doc| {
            let order = doc.get_movable_list("order");
            order.set(1, "Q").unwrap();
            order.push("s").unwrap();
        })
        .await
        .unwrap();
    remove_erin(&s).await;
    settle(&[&s.alice, &s.carol, &s.dave], s.space).await;
    let status = s.alice.checkpoint_status(&s.space).await.unwrap();
    assert_eq!(status.in_effect.map(|id| *id.as_bytes()), Some(c.0));
    for at in [&s.alice, &s.carol, &s.dave] {
        let doc = at.document(&s.space, &s.doc.stream()).await.unwrap();
        assert_eq!(order(&doc), ["p", "Q", "r", "s"]);
    }
    grant_again(&s.alice, &s, &s.erin).await;
    settle(&[&s.alice, &s.carol, &s.dave, &s.erin], s.space).await;
    for at in [&s.alice, &s.carol, &s.dave, &s.erin] {
        let doc = at.document(&s.space, &s.doc.stream()).await.unwrap();
        assert_eq!(order(&doc), ["p", "Q", "r", "s"]);
    }
}

/// What a writer wrote in a container that another writer's waiting edit
/// made has no place in the document as it is: it is left out, the
/// application learns which, and it is not withdrawn, so it enters the
/// document when the late unit returns.
#[tokio::test]
async fn text_in_another_writers_waiting_container_is_left_waiting() {
    use frasil::loro::{Container, LoroText, ValueOrContainer};
    let note = |doc: &frasil::loro::LoroDoc| match doc.get_map("meta").get("note") {
        Some(ValueOrContainer::Container(Container::Text(text))) => Some(text),
        _ => None,
    };
    let s = scene().await;
    let c = s.alice.propose_checkpoint(s.space).await.unwrap();
    write(&s.erin, s.space, &s.doc, "e").await;
    carry(&s.erin, &s.alice, s.space).await;
    s.alice
        .edit_document(s.space, &s.doc, |doc| {
            let made = doc
                .get_map("meta")
                .insert_container("note", LoroText::new())
                .unwrap();
            made.insert(0, "n").unwrap();
        })
        .await
        .unwrap();
    carry(&s.alice, &s.dave, s.space).await;
    s.dave
        .edit_document(s.space, &s.doc, |doc| {
            note(doc).unwrap().insert(1, "d").unwrap();
        })
        .await
        .unwrap();
    remove_erin(&s).await;
    let here = [&s.alice, &s.carol, &s.dave];
    sync(&here, s.space).await;
    let _ = s.carol.maintain_checkpoints(s.space).await;
    sync(&here, s.space).await;
    let status = s.alice.checkpoint_status(&s.space).await.unwrap();
    assert_eq!(status.in_effect.map(|id| *id.as_bytes()), Some(c.0));
    let work = s.dave.maintain_checkpoints(s.space).await.unwrap();
    assert!(work.written_again.is_empty(), "{:?}", work.written_again);
    assert_eq!(work.left_out.len(), 1, "{:?}", work.left_out);
    grant_again(&s.alice, &s, &s.erin).await;
    settle(&[&s.alice, &s.carol, &s.dave, &s.erin], s.space).await;
    for at in [&s.alice, &s.carol, &s.dave, &s.erin] {
        let doc = at.document(&s.space, &s.doc.stream()).await.unwrap();
        let text = note(&doc).map(|text| text.to_string());
        assert_eq!(text.as_deref(), Some("nd"));
    }
}
