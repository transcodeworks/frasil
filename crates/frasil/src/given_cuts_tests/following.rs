//! An event that declares an ID no parent gives it is void for its cuts
//! (events.md, 3.11 Cuts), whether or not the replica holds what the ID
//! names: "Following" reads the cuts of an event whose cuts are correct,
//! each of which a parent gave it, so replicas that hold different events
//! read it alike. A unit that declares the checkpoint in effect, or an
//! event after it, on a parent before it, is void at every replica, in
//! whichever order the unit and what it names arrive; the same unit
//! without the ID is late.

use super::without_the_past::{agree, append, edit_on};
use super::*;

/// Alice and Bob administer a space whose document holds "0", and Carol
/// holds `level`. A first checkpoint takes effect at the three; Carol
/// writes; Alice writes; then a second checkpoint, by Bob,
/// takes effect at Alice and Bob, and Carol does not receive it. With
/// `removed`, Alice removes Carol before the second checkpoint, and Carol
/// does not receive that either. Carol's unit, on her last event alone,
/// declares the first and, with `declares`, the second. Returns, at Alice and at Bob, the unit's
/// verdict, whether its envelope follows the second checkpoint, and
/// whether its text counts.
async fn carol_declares_the_checkpoint_she_lacks(
    level: Level,
    removed: bool,
    declares: bool,
) -> Vec<String> {
    let alice = device(1).await;
    let bob = device(2).await;
    let carol = device(3).await;
    let space = alice.create_space().await.unwrap();
    alice
        .grant_administrator(
            space,
            bob.public_keys().clone(),
            200,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    alice
        .grant_device(
            space,
            carol.public_keys().clone(),
            level,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    let doc = alice.new_document().unwrap();
    append(&alice, space, &doc, "0").await;
    carry(&alice, &bob, space).await;
    bob.enrol(&space).await.unwrap();
    carry(&bob, &alice, space).await;
    carry(&alice, &carol, space).await;
    alice.propose_checkpoint(space).await.unwrap();
    agree(&alice, &bob, space).await;
    carry(&bob, &carol, space).await;
    let c1 = in_effect(&alice, space)
        .await
        .expect("the first checkpoint");
    assert_eq!(in_effect(&carol, space).await, Some(c1));
    // Carol's last event before the second checkpoint: a unit of the
    // document, or, at `read`, a key-set statement in the system stream.
    let on = if level >= Level::Write {
        append(&carol, space, &doc, " w").await
    } else {
        unit_declaring(&carol, space, &[c1]).await
    };
    carry(&carol, &alice, space).await;
    carry(&carol, &bob, space).await;
    append(&alice, space, &doc, " a").await;
    carry(&alice, &bob, space).await;
    if removed {
        alice
            .remove(space, MemberRef::device(carol.device_id()))
            .await
            .unwrap();
        carry(&alice, &bob, space).await;
    }
    bob.propose_checkpoint(space).await.unwrap();
    agree(&bob, &alice, space).await;
    let c2 = in_effect(&alice, space)
        .await
        .expect("the second checkpoint");
    assert_ne!(c1, c2);
    assert_eq!(in_effect(&bob, space).await, Some(c2));
    assert_eq!(in_effect(&carol, space).await, Some(c1), "Carol lacks c2");

    let beside = if declares { vec![c2] } else { Vec::new() };
    let u = edit_on(&carol, space, &doc, " x", Some(vec![on]), &beside).await;
    let (cuts, _) = cuts_of(&carol, space, u).await;
    assert_eq!(cuts.contains(&c2), declares);
    assert!(cuts.contains(&c1));
    carry(&carol, &alice, space).await;
    carry(&carol, &bob, space).await;
    let mut out = Vec::new();
    for (name, at) in [("alice", &alice), ("bob", &bob)] {
        let follows = at
            .read(&space, |r| r.log().unwrap().follows(u, c2))
            .await
            .unwrap();
        out.push(format!(
            "{name}: {}; follows c2 {follows:?}; counts {}",
            status(at, space, u).await,
            text(at, space, &doc).await.contains('x'),
        ));
    }
    out
}

/// A unit, on its author's own last event before the checkpoint in
/// effect, declares that checkpoint, which its parent does not give: it is
/// void for its cuts at both members, whatever its author holds, and its
/// text does not count. Without the checkpoint the unit is late.
#[tokio::test]
async fn a_unit_that_declares_the_checkpoint_in_effect_on_a_parent_before_it_is_void() {
    for (level, removed) in [
        (Level::Write, false),
        (Level::Read, false),
        (Level::Write, true),
    ] {
        for at in carol_declares_the_checkpoint_she_lacks(level, removed, true).await {
            assert!(at.contains("BadCuts"), "{at}");
            assert!(at.ends_with("counts false"), "{at}");
        }
        for at in carol_declares_the_checkpoint_she_lacks(level, removed, false).await {
            assert!(at.contains("Late"), "{at}");
            assert!(at.contains("follows c2 Ok(false)"), "{at}");
            assert!(at.ends_with("counts false"), "{at}");
        }
    }
}

/// What `at` holds of the unit and reads of the document.
async fn held(at: &Engine, space: EventId, unit: EventId, doc: &Opening) -> String {
    format!(
        "{}; text {:?}",
        status(at, space, unit).await,
        text(at, space, doc).await
    )
}

/// Alice and Bob administer a space and Carol and Dave write in it. A
/// first checkpoint takes effect at all four, Carol writes, then a second
/// checkpoint, by Bob, takes effect at Alice, Bob and Dave, and Alice
/// writes after it, which Bob receives and Dave does not. Carol's unit, on
/// her own last event before the second checkpoint, declares the first
/// checkpoint and the ID of Alice's unit, which no parent gives it, and
/// reaches Bob and Dave.
struct Declared {
    alice: Engine,
    bob: Engine,
    dave: Engine,
    space: EventId,
    doc: Opening,
    c2: EventId,
    after: EventId,
    unit: EventId,
}

async fn carol_declares_an_event_after_the_checkpoint() -> Declared {
    let alice = device(1).await;
    let bob = device(2).await;
    let carol = device(3).await;
    let dave = device(4).await;
    let space = alice.create_space().await.unwrap();
    alice
        .grant_administrator(
            space,
            bob.public_keys().clone(),
            200,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    for other in [&carol, &dave] {
        alice
            .grant_device(
                space,
                other.public_keys().clone(),
                Level::Write,
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
    }
    let doc = alice.new_document().unwrap();
    append(&alice, space, &doc, "0").await;
    carry(&alice, &bob, space).await;
    bob.enrol(&space).await.unwrap();
    carry(&bob, &alice, space).await;
    carry(&alice, &carol, space).await;
    carry(&alice, &dave, space).await;
    alice.propose_checkpoint(space).await.unwrap();
    agree(&alice, &bob, space).await;
    carry(&bob, &carol, space).await;
    carry(&bob, &dave, space).await;
    let c1 = in_effect(&alice, space).await.expect("the first");
    let on = append(&carol, space, &doc, " w").await;
    for other in [&alice, &bob, &dave] {
        carry(&carol, other, space).await;
    }
    append(&alice, space, &doc, " a").await;
    carry(&alice, &bob, space).await;
    bob.propose_checkpoint(space).await.unwrap();
    agree(&bob, &alice, space).await;
    carry(&bob, &dave, space).await;
    let c2 = in_effect(&alice, space).await.expect("the second");
    assert_ne!(c1, c2);
    assert_eq!(in_effect(&dave, space).await, Some(c2));
    let after = append(&alice, space, &doc, " e").await;
    carry(&alice, &bob, space).await;
    assert!(cuts_of(&alice, space, after).await.0.contains(&c2));

    let unit = edit_on(&carol, space, &doc, " x", Some(vec![on]), &[after]).await;
    let (cuts, _) = cuts_of(&carol, space, unit).await;
    assert!(cuts.contains(&c1) && cuts.contains(&after));
    carry(&carol, &bob, space).await;
    carry(&carol, &dave, space).await;
    let declared = Declared {
        alice,
        bob,
        dave,
        space,
        doc,
        c2,
        after,
        unit,
    };
    assert!(declared.holds_after(&declared.bob).await);
    assert!(!declared.holds_after(&declared.dave).await);
    declared
}

impl Declared {
    /// Whether `at` holds Alice's unit after the second checkpoint.
    async fn holds_after(&self, at: &Engine) -> bool {
        let after = self.after;
        at.read(&self.space, |r| r.log().unwrap().contains(after))
            .await
            .unwrap()
    }
}

/// An event that declares an ID no parent gives it is void for its cuts
/// whether or not the replica holds what the ID names (events.md, 3.11
/// Cuts). Bob holds Alice's unit when Carol's arrives, and Dave does not:
/// both void Carol's unit, and once Dave holds Alice's unit, and when he
/// takes the space's events in again, he judges it as Bob does. Dave's
/// next unit cites it, declares the second checkpoint alone and is valid
/// at Bob, and the texts agree throughout.
#[tokio::test]
async fn a_unit_that_declares_an_event_after_the_checkpoint_is_void_whichever_arrives_first() {
    let d = carol_declares_an_event_after_the_checkpoint().await;
    let (space, unit) = (d.space, d.unit);
    let at_bob = held(&d.bob, space, unit, &d.doc).await;
    let at_dave = held(&d.dave, space, unit, &d.doc).await;
    assert!(at_bob.contains("BadCuts"), "{at_bob}");
    assert!(at_dave.contains("Void"), "{at_dave}");
    assert!(!text(&d.bob, space, &d.doc).await.contains('x'));
    assert!(!text(&d.dave, space, &d.doc).await.contains('x'));
    carry(&d.alice, &d.dave, space).await;
    assert!(d.holds_after(&d.dave).await);
    assert_eq!(
        held(&d.dave, space, unit, &d.doc).await,
        at_bob,
        "Dave as Bob"
    );
    // Judged again from what Dave holds, as when he opens the space.
    let again = d.dave.events(&space).await;
    d.dave.ingest(space, again).await.unwrap();
    assert_eq!(held(&d.dave, space, unit, &d.doc).await, at_bob);
    let next = append(&d.dave, space, &d.doc, " d").await;
    assert!(parents_of(&d.dave, space, next).await.contains(&unit));
    assert_eq!(cuts_of(&d.dave, space, next).await, (vec![d.c2], true));
    carry(&d.dave, &d.bob, space).await;
    assert!(cuts_of(&d.bob, space, next).await.1, "valid at Bob");
    assert_eq!(
        text(&d.bob, space, &d.doc).await,
        text(&d.dave, space, &d.doc).await
    );
    assert_eq!(
        held(&d.bob, space, unit, &d.doc).await,
        held(&d.dave, space, unit, &d.doc).await
    );
}

/// A unit that arrives and is named in the cuts of an event held as void
/// makes the refresh judge the whole view again (events.md, 3.11 Cuts):
/// which void the event is named reads through the unit. Dave, who lacks
/// Alice's unit, names Carol's unit late, since it does not follow the
/// second checkpoint as far as he can read; once Alice's unit arrives,
/// alone, he names it `BadCuts`, as Bob does.
#[tokio::test]
async fn a_unit_named_in_the_cuts_of_a_void_event_has_the_view_judged_again() {
    let d = carol_declares_an_event_after_the_checkpoint().await;
    let (space, unit) = (d.space, d.unit);
    let before = status(&d.dave, space, unit).await;
    assert!(before.contains("Late"), "{before}");
    let signed = d
        .alice
        .read(&space, |r| {
            r.log().unwrap().event(d.after).unwrap().signed()
        })
        .await
        .unwrap();
    d.dave.ingest(space, vec![signed]).await.unwrap();
    assert!(d.holds_after(&d.dave).await);
    let now = status(&d.dave, space, unit).await;
    assert!(now.contains("BadCuts"), "{now}");
    assert_eq!(now, status(&d.bob, space, unit).await);
}
