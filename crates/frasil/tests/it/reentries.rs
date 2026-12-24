//! A member added to a granted team again writes again in the space that
//! grants it (roster.md, 3.11 "Re-entries"; units.md, 2.5 "Refs"): Bob
//! leaves the team, the space above answers, and the team takes him back.
//! His units above name the team's roster heads, which have his return in
//! their past, so they stand at every device, whether it holds the team's
//! past or not; his key events through the team stay refused, and each
//! later end needs a return of its own.
#![cfg(feature = "adapter-loro")]

use crate::granted_checkpoints::{
    NO_FORGETTING, Scene, carry, class_of, device_on, grant, in_effect, scene, text, verdict_map,
    write,
};
use frasil_events::EventId;
use frasil_space::{Level, MemberRef};

const BOB: usize = 2;

/// Bob writes "ONE ", is removed from the team, the space above answers;
/// with `checkpoint`, the team's checkpoint takes effect among the others;
/// Alice adds Bob to the team again and runs upkeep above. Gives Bob's
/// first unit.
async fn returned(s: &Scene, checkpoint: bool) -> EventId {
    let (all, rest) = (s.all(), others(s));
    let one = write(s.at(BOB), s.above, &s.doc, "ONE ").await;
    s.exchange(&all).await;
    s.remove(0, BOB).await;
    s.exchange(&rest).await;
    let answered = s.upkeep_in(&[0], &rest, &s.spaces(), s.above, 4).await;
    assert!(answered.iter().sum::<usize>() >= 1, "{answered:?}");
    if checkpoint {
        s.checkpoint_among(&rest).await;
        s.upkeep_in(&rest, &rest, &s.spaces(), s.above, 4).await;
    }
    grant(s.at(0), s.at(BOB), s.team, Level::Write).await;
    s.exchange(&all).await;
    s.upkeep(&[0], 4).await;
    one
}

/// Every device but Bob.
fn others(s: &Scene) -> Vec<usize> {
    s.all().into_iter().filter(|&i| i != BOB).collect()
}

/// The verdict of `id` above at each of `at`.
async fn classes(s: &Scene, at: &[usize], id: EventId) -> Vec<String> {
    classes_in(s, at, s.above, id).await
}

/// The verdict of `id` in `space` at each of `at`.
async fn classes_in(s: &Scene, at: &[usize], space: EventId, id: EventId) -> Vec<String> {
    let mut out = Vec::new();
    for &i in at {
        out.push(class_of(s.at(i), space, id).await);
    }
    out
}

/// Bob writes once the team takes him back, before the space above has
/// signed anything since: his unit stands at once.
#[tokio::test]
async fn a_unit_right_after_the_return_stands() {
    let s = scene(1, 2, NO_FORGETTING).await;
    let rest = others(&s);
    s.remove(0, BOB).await;
    s.exchange(&rest).await;
    s.upkeep_in(&[0], &rest, &s.spaces(), s.above, 4).await;
    grant(s.at(0), s.at(BOB), s.team, Level::Write).await;
    carry(s.at(0), s.at(BOB), s.team).await;
    carry(s.at(0), s.at(BOB), s.above).await;
    let early = write(s.at(BOB), s.above, &s.doc, "EARLY ").await;
    s.exchange(&s.all()).await;
    assert_eq!(classes(&s, &s.all(), early).await, ["Valid"; 4]);
}

/// What Bob wrote while out of the team, after the space above answered,
/// stays refused once he is back; what he writes after his return stands.
#[tokio::test]
async fn text_written_while_out_stays_refused() {
    let s = scene(1, 2, NO_FORGETTING).await;
    let rest = others(&s);
    s.remove(0, BOB).await;
    s.exchange(&rest).await;
    s.upkeep_in(&[0], &rest, &s.spaces(), s.above, 4).await;
    // Bob has not heard of his removal, only of the answer above.
    carry(s.at(0), s.at(BOB), s.above).await;
    let out = write(s.at(BOB), s.above, &s.doc, "OUT ").await;
    for i in &rest {
        carry(s.at(BOB), s.at(*i), s.above).await;
    }
    assert_eq!(classes(&s, &rest, out).await, ["RefusedAfterResponse"; 3]);
    grant(s.at(0), s.at(BOB), s.team, Level::Write).await;
    s.exchange(&s.all()).await;
    s.upkeep(&[0], 4).await;
    let back = write(s.at(BOB), s.above, &s.doc, "BACK ").await;
    s.exchange(&s.all()).await;
    for i in s.all() {
        assert_eq!(
            class_of(s.at(i), s.above, out).await,
            "RefusedAfterResponse",
            "{i}"
        );
        assert_eq!(class_of(s.at(i), s.above, back).await, "Valid", "{i}");
    }
}

/// Each end needs a return of its own: Bob, back in the team, is removed
/// a second time. What he wrote before that answer stays; what he writes
/// after it is refused, and he reads nothing new above. Added a third
/// time, he writes again, and the text from while he was out stays
/// refused.
#[tokio::test]
async fn a_second_removal_needs_a_second_return() {
    for checkpoint in [false, true] {
        let s = scene(1, 2, NO_FORGETTING).await;
        let (all, rest) = (s.all(), others(&s));
        returned(&s, checkpoint).await;
        let two = write(s.at(BOB), s.above, &s.doc, "TWO ").await;
        s.exchange(&all).await;
        s.remove(0, BOB).await;
        s.exchange(&rest).await;
        let pre = write(s.at(BOB), s.above, &s.doc, "PRE ").await;
        for &i in &rest {
            carry(s.at(BOB), s.at(i), s.above).await;
        }
        let answered = s.upkeep_in(&[0], &rest, &s.spaces(), s.above, 4).await;
        assert!(answered.iter().sum::<usize>() >= 1, "{answered:?}");
        carry(s.at(0), s.at(BOB), s.above).await;
        let post = write(s.at(BOB), s.above, &s.doc, "POST ").await;
        for &i in &rest {
            carry(s.at(BOB), s.at(i), s.above).await;
        }
        assert_eq!(classes(&s, &rest, two).await, ["Valid"; 3]);
        assert_eq!(classes(&s, &rest, pre).await, ["Valid"; 3]);
        assert_eq!(
            classes(&s, &rest, post).await,
            ["RefusedAfterResponse"; 3],
            "checkpoint: {checkpoint}"
        );
        assert!(!s.reads_new(0, BOB, "HIDDEN ").await);
        grant(s.at(0), s.at(BOB), s.team, Level::Write).await;
        s.exchange(&all).await;
        s.upkeep(&[0], 4).await;
        let three = write(s.at(BOB), s.above, &s.doc, "THREE ").await;
        s.exchange(&all).await;
        assert_eq!(classes(&s, &all, three).await, ["Valid"; 4]);
        assert_eq!(classes(&s, &all, post).await, ["RefusedAfterResponse"; 4]);
    }
}

/// With the team's checkpoint between Bob's removal and his return, Gwen
/// joins the team and forgets its past: she holds no end of Bob's path,
/// Alice holds it and his return. Both judge Bob's later unit valid, as
/// do Carol and Dora after a restart, and Gwen after one.
#[tokio::test]
async fn devices_with_and_without_the_team_past_agree_on_a_return() {
    let mut s = scene(1, 2, NO_FORGETTING).await;
    returned(&s, true).await;
    let two = write(s.at(BOB), s.above, &s.doc, "TWO ").await;
    s.exchange(&s.all()).await;
    let gwen = s.newcomer_that_forgot(&[s.above]).await;
    s.exchange(&s.all()).await;
    let all = s.all();
    assert_eq!(classes(&s, &all, two).await, ["Valid"; 5]);
    s.restart(gwen).await;
    s.restart(3).await;
    assert_eq!(classes(&s, &all, two).await, ["Valid"; 5]);
    // Gwen writes in turn; her unit carries the team's heads, since she
    // does not hold its past, and stands everywhere.
    let hers = write(s.at(gwen), s.above, &s.doc, "GWEN ").await;
    s.exchange(&s.all()).await;
    assert_eq!(classes(&s, &all, hers).await, ["Valid"; 5]);
}

/// Bob's key events through the team stay refused after his return: when
/// a change of the team is due above and Bob is the only writer there
/// that runs upkeep, he signs none, and his text waits for the others'
/// answer, which then lets it stand. Every device ends on the same key
/// state above.
#[tokio::test]
async fn a_returning_member_signs_no_key_event_above() {
    let s = scene(1, 2, NO_FORGETTING).await;
    let all = s.all();
    returned(&s, false).await;
    // Dora leaves the team; only Bob runs upkeep above.
    s.remove(1, 3).await;
    for space in s.spaces() {
        carry(s.at(1), s.at(BOB), space).await;
    }
    for _ in 0..4 {
        let done = s.at(BOB).maintain(s.above).await.unwrap();
        assert!(done.rotation.is_none() && done.delivery.is_none());
        s.clock.advance(10);
    }
    s.exchange(&all).await;
    let signed = s.upkeep(&[0, 1], 4).await;
    assert!(signed.iter().sum::<usize>() >= 1, "{signed:?}");
    let after = write(s.at(BOB), s.above, &s.doc, "AFTER ").await;
    s.exchange(&all).await;
    assert_eq!(classes(&s, &[0, 1, BOB], after).await, ["Valid"; 3]);
    let mut states = Vec::new();
    for i in [0, 1, BOB] {
        states.push(
            s.at(i)
                .read(&s.above, |r| r.current().map(|c| c.ids().to_vec()))
                .await
                .unwrap(),
        );
    }
    assert!(states.windows(2).all(|w| w[0] == w[1]), "{states:?}");
}

/// A level change beside the removal is no return: Carol, an
/// administrator who had not seen Alice remove Bob, changes his level in
/// the team. Where both meet, Bob is out of the team: his text above,
/// written before he heard of either, is refused once answered, and once
/// he holds both he cannot write there.
#[tokio::test]
async fn a_change_beside_the_removal_is_no_return() {
    let s = scene(2, 2, NO_FORGETTING).await;
    let bob = 3;
    let rest = [0, 1, 2, 4];
    s.remove(0, bob).await;
    s.at(1)
        .set_level(
            s.team,
            MemberRef::device(s.at(bob).device_id()),
            Level::Write,
        )
        .await
        .unwrap();
    s.exchange(&rest).await;
    s.upkeep_in(&rest, &rest, &s.spaces(), s.above, 6).await;
    let level = s
        .at(0)
        .read(&s.team, |r| r.level_of(&s.at(bob).device_id()))
        .await
        .unwrap();
    assert_eq!(level, None);
    let unit = write(s.at(bob), s.above, &s.doc, "BESIDE ").await;
    for i in rest {
        carry(s.at(bob), s.at(i), s.above).await;
    }
    assert_eq!(classes(&s, &rest, unit).await, ["RefusedAfterResponse"; 4]);
    for space in s.spaces() {
        carry(s.at(1), s.at(bob), space).await;
    }
    let refused = s
        .at(bob)
        .edit_document(s.above, &s.doc, |d| {
            d.get_text("body").insert(0, "AGAIN ").unwrap();
        })
        .await;
    assert!(refused.is_err(), "{refused:?}");
}

/// Carol, an administrator of the team, adds Bob again after his removal
/// was answered, while Alice removes Carol beside it: the return is void
/// once both meet, and Bob's text above, which stood where only the
/// return was held, is refused again everywhere.
#[tokio::test]
async fn a_voided_return_counts_no_more() {
    let s = scene(2, 2, NO_FORGETTING).await;
    let (alice, carol, bob) = (0, 1, 3);
    let all = s.all();
    let rest = [0, 1, 2, 4];
    s.remove(alice, bob).await;
    s.exchange(&rest).await;
    s.upkeep_in(&[alice], &rest, &s.spaces(), s.above, 4).await;
    grant(s.at(carol), s.at(bob), s.team, Level::Write).await;
    s.at(alice)
        .remove(s.team, MemberRef::device(s.at(carol).device_id()))
        .await
        .unwrap();
    // Carol, Bob and Erin hold the return and not Carol's removal.
    let near = [carol, bob, 4];
    s.exchange_spaces(&near, &s.spaces()).await;
    let unit = write(s.at(bob), s.above, &s.doc, "BRIEF ").await;
    s.exchange_spaces(&near, &s.spaces()).await;
    assert_eq!(classes(&s, &near, unit).await, ["Valid"; 3]);
    s.exchange(&all).await;
    let none = s
        .at(alice)
        .read(&s.team, |r| r.level_of(&s.at(bob).device_id()))
        .await
        .unwrap();
    assert_eq!(none, None, "the return is void");
    assert_eq!(
        classes(&s, &[alice, 2, 4], unit).await,
        ["RefusedAfterResponse"; 3]
    );
}

/// Alice removes Bob from the team, and then Carol, an administrator;
/// Carol, having seen Bob's removal and not her own, adds Bob again. Her
/// grant is void, as her removal attacks it (`RemovedConcurrently`), so it
/// is no return: Bob's text above is refused, and he reads nothing new
/// there.
#[tokio::test]
async fn a_return_by_a_removed_administrator_counts_for_nothing() {
    let s = scene(2, 2, NO_FORGETTING).await;
    let (alice, carol, bob) = (0, 1, 3);
    let rest = [0, 2, 4];
    s.remove(alice, bob).await;
    carry(s.at(alice), s.at(carol), s.team).await;
    s.at(alice)
        .remove(s.team, MemberRef::device(s.at(carol).device_id()))
        .await
        .unwrap();
    s.exchange(&rest).await;
    s.upkeep_in(&rest, &rest, &s.spaces(), s.above, 6).await;
    let again = s
        .at(carol)
        .grant_device(
            s.team,
            s.at(bob).public_keys().clone(),
            Level::Write,
            frasil_space::HistoryMode::WithHistory,
            frasil_space::Via::Code,
        )
        .await
        .unwrap();
    for i in rest {
        carry(s.at(carol), s.at(i), s.team).await;
    }
    s.exchange(&rest).await;
    s.upkeep_in(&rest, &rest, &s.spaces(), s.above, 4).await;
    assert_eq!(
        classes_in(&s, &rest, s.team, again).await,
        ["RemovedConcurrently"; 3]
    );
    for space in s.spaces() {
        carry(s.at(alice), s.at(bob), space).await;
        carry(s.at(carol), s.at(bob), space).await;
    }
    let level = s
        .at(alice)
        .read(&s.team, |r| r.level_of(&s.at(bob).device_id()))
        .await
        .unwrap();
    assert_eq!(level, None);
    if let Ok(unit) = s
        .at(bob)
        .edit_document(s.above, &s.doc, |d| {
            d.get_text("body").insert(0, "VOID ").unwrap();
        })
        .await
    {
        for i in rest {
            carry(s.at(bob), s.at(i), s.above).await;
        }
        assert_eq!(classes(&s, &rest, unit).await, ["RefusedAfterResponse"; 3]);
    }
    assert!(!s.reads_new(alice, bob, "NOPE ").await);
}

/// A team of a team: the space above grants the team, which grants an
/// inner team Bob is in. Removed from the inner team, then added to it
/// again, Bob writes above again.
#[tokio::test]
async fn a_return_to_a_team_inside_the_team_counts() {
    let s = scene(1, 1, NO_FORGETTING).await;
    let bob = device_on(140, &s.clock, NO_FORGETTING).await;
    let alice = s.at(0);
    let inner = alice.create_space().await.unwrap();
    for i in [1, 2] {
        grant(alice, s.at(i), inner, Level::Write).await;
    }
    grant(alice, &bob.engine, inner, Level::Write).await;
    alice
        .grant_space(s.team, inner, Level::Write)
        .await
        .unwrap();
    let spaces = [inner, s.team, s.above];
    let all = s.all();
    let meet = async |with: bool| {
        for _ in 0..3 {
            s.exchange_spaces(&all, &spaces).await;
            if with {
                for space in spaces {
                    carry(alice, &bob.engine, space).await;
                    carry(&bob.engine, alice, space).await;
                }
            }
        }
    };
    meet(true).await;
    s.upkeep_in(&[0], &all, &spaces, s.above, 3).await;
    alice
        .remove(inner, MemberRef::device(bob.engine.device_id()))
        .await
        .unwrap();
    meet(false).await;
    let answered = s.upkeep_in(&[0, 1], &all, &spaces, s.above, 6).await;
    assert!(answered.iter().sum::<usize>() >= 1, "{answered:?}");
    grant(alice, &bob.engine, inner, Level::Write).await;
    meet(true).await;
    s.upkeep_in(&[0], &all, &spaces, s.above, 4).await;
    meet(true).await;
    let back = write(&bob.engine, s.above, &s.doc, "BACK ").await;
    for i in [0, 1] {
        carry(&bob.engine, s.at(i), s.above).await;
        assert_eq!(class_of(s.at(i), s.above, back).await, "Valid");
    }
}

/// Bob is a person with two devices, granted in the team as a person,
/// removed and granted again; a third device joins his list afterwards.
/// Each of the three writes above again. Once his list revokes one of
/// them, that device's text above has no path (`NotAWriter`).
#[tokio::test]
async fn every_device_of_a_returning_person_writes_again() {
    let s = scene(1, 1, NO_FORGETTING).await;
    let mut devs = Vec::new();
    for k in 0..3 {
        devs.push(device_on(120 + k, &s.clock, NO_FORGETTING).await);
    }
    let person = devs[0].engine.make_person(&[7; 32]).await.unwrap().person;
    let add = async |d: &crate::granted_checkpoints::Device| {
        let first = &devs[0].engine;
        let (keys, proof) = d.engine.list_keys(&person, &first.device_id());
        first.add_device(keys, proof).await.unwrap();
        d.engine
            .adopt_person(person, first.list_events(&person).await, &[7; 32])
            .await
            .unwrap();
    };
    let list_to = async |to: &frasil::advanced::Engine| {
        to.receive_list(devs[0].engine.list_events(&person).await)
            .await
            .unwrap();
    };
    add(&devs[1]).await;
    for i in s.all() {
        list_to(s.at(i)).await;
    }
    let join = async || {
        s.at(0)
            .grant_person(
                s.team,
                person,
                Level::Write,
                frasil_space::HistoryMode::WithHistory,
                frasil_space::Via::Code,
            )
            .await
            .unwrap();
    };
    let people: Vec<&frasil::advanced::Engine> = devs.iter().map(|d| &d.engine).collect();
    let spread = async |who: &[usize]| {
        for _ in 0..3 {
            for &p in who {
                for space in s.spaces() {
                    carry(s.at(0), people[p], space).await;
                    carry(people[p], s.at(0), space).await;
                }
            }
            s.exchange(&s.all()).await;
        }
    };
    join().await;
    spread(&[0, 1]).await;
    s.upkeep(&[0], 2).await;
    s.at(0)
        .remove(s.team, MemberRef::person(person))
        .await
        .unwrap();
    s.exchange(&s.all()).await;
    let answered = s.upkeep(&[0], 4).await;
    assert!(answered.iter().sum::<usize>() >= 1, "{answered:?}");
    join().await;
    add(&devs[2]).await;
    for i in s.all() {
        list_to(s.at(i)).await;
    }
    list_to(people[1]).await;
    spread(&[0, 1, 2]).await;
    for (p, engine) in people.iter().enumerate() {
        let _ = engine.maintain_all().await;
        spread(&[p]).await;
    }
    s.upkeep(&[0], 3).await;
    spread(&[0, 1, 2]).await;
    for (p, engine) in people.iter().enumerate() {
        let unit = write(engine, s.above, &s.doc, &format!("P{p} ")).await;
        spread(&[p]).await;
        assert_eq!(
            classes(&s, &s.all(), unit).await,
            ["Valid"; 3],
            "device {p}"
        );
    }
    people[0]
        .revoke_device(people[1].device_id())
        .await
        .unwrap();
    for i in s.all() {
        list_to(s.at(i)).await;
    }
    s.exchange(&s.all()).await;
    s.upkeep(&[0], 5).await;
    if let Ok(unit) = people[1]
        .edit_document(s.above, &s.doc, |d| {
            d.get_text("body").insert(0, "REVOKED ").unwrap();
        })
        .await
    {
        carry(people[1], s.at(0), s.above).await;
        s.exchange(&s.all()).await;
        assert_eq!(classes(&s, &s.all(), unit).await, ["NotAWriter"; 3]);
    }
}

/// Upkeep as the client runs it at each of `at`, in every space: upkeep,
/// then the body keys owed (`Engine::top_up`); then they exchange and
/// `step` seconds pass.
async fn top_up(s: &Scene, at: &[usize], rounds: usize, step: u64) {
    for _ in 0..rounds {
        for &i in at {
            for space in s.spaces() {
                let _ = s.at(i).maintain(space).await;
                let _ = s.at(i).top_up(space).await;
            }
        }
        s.exchange(at).await;
        s.clock.advance(step);
    }
}

/// A return that the team's checkpoint leaves late, with a second removal
/// after it: Bob is removed and the space above answers; one administrator
/// adds him back, Bob writes, another administrator removes him again,
/// and Alice checkpoints the team having seen neither. A newcomer granted
/// after the checkpoint holds the second removal sealed under a state no
/// delivery reaches (roster.md, 3.9): until a writer hands it that key it
/// counts no return of Bob's (3.11, "Re-entries"), and once it has the key
/// it takes the checkpoint into effect and refuses Bob's text as every
/// other device does.
#[tokio::test]
async fn a_return_the_team_checkpoint_left_late_counts_nowhere() {
    let mut s = scene(2, 2, NO_FORGETTING).await;
    let bob = 3;
    let rest = [0, 1, 2, 4];
    s.remove(1, bob).await;
    s.exchange(&rest).await;
    let answered = s.upkeep_in(&[0], &rest, &s.spaces(), s.above, 4).await;
    assert!(answered.iter().sum::<usize>() >= 1, "{answered:?}");
    grant(s.at(2), s.at(bob), s.team, Level::Write).await;
    carry(s.at(2), s.at(bob), s.team).await;
    let late = write(s.at(bob), s.above, &s.doc, "LATE ").await;
    carry(s.at(2), s.at(1), s.team).await;
    s.at(1)
        .remove(s.team, MemberRef::device(s.at(bob).device_id()))
        .await
        .unwrap();
    s.at(0).propose_checkpoint(s.team).await.unwrap();
    for _ in 0..3 {
        for at in 0..3 {
            for from in 0..3 {
                if at != from {
                    carry(s.at(from), s.at(at), s.team).await;
                }
            }
            let _ = s.at(at).acknowledge_checkpoint(s.team).await;
        }
    }
    for _ in 0..3 {
        s.exchange(&s.all()).await;
    }
    s.upkeep(&s.all(), 4).await;
    let newcomer = device_on(78, &s.clock, frasil::CheckpointPolicy::MANUAL).await;
    s.at(0)
        .grant_device(
            s.team,
            newcomer.engine.public_keys().clone(),
            Level::Write,
            frasil_space::HistoryMode::WithHistory,
            frasil_space::Via::Code,
        )
        .await
        .unwrap();
    s.devs.push(newcomer);
    let g = s.devs.len() - 1;
    let every = s.all();
    for _ in 0..3 {
        s.exchange(&every).await;
    }
    s.upkeep(&every, 4).await;
    // Before any device hands the key: the newcomer cannot open the second
    // removal and does not hold the checkpoint in effect.
    let sealed = verdict_map(s.at(g), s.team)
        .await
        .into_values()
        .filter(|class| class == "Sealed")
        .count();
    assert!(sealed >= 1, "the newcomer holds the second removal sealed");
    assert!(in_effect(s.at(g), s.team).await.is_none());
    assert_eq!(
        class_of(s.at(0), s.above, late).await,
        "RefusedAfterResponse"
    );
    assert_ne!(class_of(s.at(g), s.above, late).await, "Valid");
    assert!(!text(s.at(g), s.above, &s.doc).await.contains("LATE"));
    // Once a writer hands it the key.
    top_up(&s, &every, 12, 1).await;
    top_up(&s, &every, 6, 120).await;
    assert!(in_effect(s.at(g), s.team).await.is_some());
    for i in every.into_iter().filter(|&i| i != bob) {
        assert_eq!(
            class_of(s.at(i), s.above, late).await,
            "RefusedAfterResponse",
            "device {i}"
        );
        assert!(
            !text(s.at(i), s.above, &s.doc).await.contains("LATE"),
            "{i}"
        );
    }
    // The same once the newcomer forgets what it can and opens again; a
    // second newcomer that starts from the team's checkpoint holds Bob's
    // text pending, as it holds any former member's (roster.md, 3.15.8).
    s.at(g).forget_before_checkpoint(s.team).await.unwrap();
    s.restart(g).await;
    let h = s.newcomer_that_forgot(&[s.above]).await;
    let every = s.all();
    top_up(&s, &every, 6, 120).await;
    for (i, class) in [(g, "RefusedAfterResponse"), (h, "Pending")] {
        assert!(in_effect(s.at(i), s.team).await.is_some(), "{i}");
        assert_eq!(class_of(s.at(i), s.above, late).await, class, "{i}");
        assert!(
            !text(s.at(i), s.above, &s.doc).await.contains("LATE"),
            "{i}"
        );
    }
}

/// A space event of the team that no replica can open (roster.md, 3.9),
/// on the team's heads as `from` holds them, signed by a key no record
/// names: the body of the team's latest event that does not rotate. Its
/// body key is derived from its author and sequence number, so under
/// another author every replica that holds the state finds `BadSeal`.
async fn unopenable(s: &Scene, from: usize) -> Vec<u8> {
    use frasil_crypto::schemes::{Scheme, Signer};
    use frasil_events::{Envelope, kind};
    let heads = s.at(from).read(&s.team, |r| r.heads()).await.unwrap();
    for signed in s.at(from).events(&s.team).await.into_iter().rev() {
        let event = frasil_events::decode(&signed).unwrap();
        if event.kind() != kind::SPACE || event.is_genesis() {
            continue;
        }
        let rotates = frasil_keys::body::VisiblePart::read(
            event.unverified_body(),
            event.author(),
            event.seq(),
        )
        .is_ok_and(|visible| visible.rotates());
        if rotates {
            continue;
        }
        let signer = Signer::from_seeds(&[0x61; 32], &[0x61; 32], None);
        return Envelope {
            kind: kind::SPACE,
            log: Some(s.team),
            ed: *signer.identity_key(),
            kc: *signer.kc(),
            seq: 1,
            prev: None,
            parents: heads,
            cuts: Vec::new(),
            body: event.unverified_body().to_vec(),
            scheme: Scheme::Hybrid,
        }
        .sign(&signer);
    }
    panic!("the team has an event that does not rotate");
}

/// An event of the team that nobody can open, from a key that never was
/// in the team, takes no return away: Bob's text, and what others wrote
/// after it in the same document, stay at every device.
#[tokio::test]
async fn an_event_of_the_team_nobody_can_open_takes_no_return_away() {
    let s = scene(1, 2, NO_FORGETTING).await;
    let all = s.all();
    returned(&s, false).await;
    let back = write(s.at(BOB), s.above, &s.doc, "BACK ").await;
    s.exchange(&all).await;
    write(s.at(3), s.above, &s.doc, "AFTER ").await;
    s.exchange(&all).await;
    assert_eq!(classes(&s, &all, back).await, ["Valid"; 4]);
    let forged = unopenable(&s, 0).await;
    let id = frasil_events::decode(&forged).unwrap().id();
    s.at(1).ingest(s.team, vec![forged]).await.unwrap();
    s.exchange(&all).await;
    for i in all {
        assert_eq!(class_of(s.at(i), s.team, id).await, "BadSeal", "{i}");
        assert_eq!(class_of(s.at(i), s.above, back).await, "Valid", "{i}");
        let shown = text(s.at(i), s.above, &s.doc).await;
        assert!(
            shown.contains("BACK") && shown.contains("AFTER"),
            "{i}: {shown}"
        );
    }
}

/// A newcomer that cannot yet open a late removal of another member
/// counts no return of Bob's (roster.md, 3.11, "Re-entries"). The space
/// above takes a checkpoint meanwhile, and the newcomer keeps the past
/// above until it can judge Bob's unit (roster.md, 3.15.6): once it has
/// the key it judges that unit as every other device does, then forgets,
/// and still does after a restart.
#[tokio::test]
async fn a_return_held_back_for_a_key_counts_after_forgetting_above() {
    let mut s = scene(2, 3, NO_FORGETTING).await;
    let (bob, other) = (3, 5);
    let rest = [0, 1, 2, 4, 5];
    s.remove(1, bob).await;
    s.exchange(&rest).await;
    s.upkeep_in(&[0], &rest, &s.spaces(), s.above, 4).await;
    grant(s.at(2), s.at(bob), s.team, Level::Write).await;
    s.exchange(&s.all()).await;
    s.upkeep(&[0], 4).await;
    let back = write(s.at(bob), s.above, &s.doc, "BACK ").await;
    s.exchange(&s.all()).await;
    // Administrator 1 removes another writer; Alice checkpoints the team
    // without having seen it.
    s.at(1)
        .remove(s.team, MemberRef::device(s.at(other).device_id()))
        .await
        .unwrap();
    s.at(0).propose_checkpoint(s.team).await.unwrap();
    for _ in 0..3 {
        for at in 0..3 {
            for from in 0..3 {
                if at != from {
                    carry(s.at(from), s.at(at), s.team).await;
                }
            }
            let _ = s.at(at).acknowledge_checkpoint(s.team).await;
        }
    }
    for _ in 0..3 {
        s.exchange(&s.all()).await;
    }
    s.upkeep(&s.all(), 4).await;
    let newcomer = device_on(78, &s.clock, frasil::CheckpointPolicy::MANUAL).await;
    grant(s.at(0), &newcomer.engine, s.team, Level::Write).await;
    s.devs.push(newcomer);
    let g = s.devs.len() - 1;
    let every = s.all();
    for _ in 0..3 {
        s.exchange(&every).await;
    }
    s.upkeep(&every, 4).await;
    assert_eq!(class_of(s.at(0), s.above, back).await, "Valid");
    assert_eq!(
        class_of(s.at(g), s.above, back).await,
        "RefusedAfterResponse",
        "the newcomer holds the late removal sealed"
    );
    // The space above takes a checkpoint; the newcomer forgets its past.
    s.at(0).propose_checkpoint(s.above).await.unwrap();
    let _ = s.at(0).acknowledge_checkpoint(s.above).await;
    for _ in 0..3 {
        for &i in &every[1..] {
            carry(s.at(0), s.at(i), s.above).await;
            let _ = s.at(i).acknowledge_checkpoint(s.above).await;
            carry(s.at(i), s.at(0), s.above).await;
        }
    }
    assert!(in_effect(s.at(g), s.above).await.is_some());
    assert_eq!(
        s.at(g).forget_before_checkpoint(s.above).await.unwrap(),
        0,
        "the past above is kept while Bob's unit waits for the key"
    );
    // Once a writer hands it the key.
    top_up(&s, &every, 12, 1).await;
    top_up(&s, &every, 6, 120).await;
    assert!(in_effect(s.at(g), s.team).await.is_some());
    assert_eq!(class_of(s.at(g), s.above, back).await, "Valid");
    assert!(s.at(g).forget_before_checkpoint(s.above).await.unwrap() > 0);
    let later = write(s.at(3), s.above, &s.doc, "LATER ").await;
    s.exchange(&every).await;
    s.restart(g).await;
    s.exchange(&every).await;
    assert_eq!(class_of(s.at(g), s.above, back).await, "Valid");
    assert_eq!(class_of(s.at(g), s.above, later).await, "Valid");
    let shown = text(s.at(g), s.above, &s.doc).await;
    assert!(shown.contains("BACK") && shown.contains("LATER"), "{shown}");
}

/// A space event of the team that no replica can open, signed by device
/// `by` next in its own chain, on the team's heads as `from` holds them:
/// the body of the team's latest event that does not rotate, sealed under
/// a "state" that names an event of its past that is no rotation, so that
/// no replica derives its key and every replica holds it `Sealed`
/// (roster.md, 3.9).
async fn sealed_by(s: &Scene, from: usize, by: usize) -> Vec<u8> {
    use frasil_events::{Envelope, kind};
    use frasil_keys::body::{Seal, VisiblePart};
    let signer = s.signer_of(by);
    let heads = s.at(from).read(&s.team, |r| r.heads()).await.unwrap();
    let events: Vec<_> = s
        .at(from)
        .events(&s.team)
        .await
        .iter()
        .map(|signed| frasil_events::decode(signed).unwrap())
        .collect();
    let mut draft = Envelope {
        kind: kind::SPACE,
        log: Some(s.team),
        ed: *signer.identity_key(),
        kc: *signer.kc(),
        seq: 1,
        prev: None,
        parents: heads,
        cuts: Vec::new(),
        body: Vec::new(),
        scheme: frasil_crypto::schemes::Scheme::Hybrid,
    };
    let author = draft.author();
    if let Some(last) = events
        .iter()
        .filter(|event| *event.author() == author)
        .max_by_key(|event| event.seq())
    {
        draft.seq = last.seq() + 1;
        draft.prev = Some(last.id());
    }
    for event in events.iter().rev() {
        if event.kind() != kind::SPACE || event.is_genesis() {
            continue;
        }
        let Ok(mut visible) =
            VisiblePart::read(event.unverified_body(), event.author(), event.seq())
        else {
            continue;
        };
        if visible.rotates() {
            continue;
        }
        visible.seal = Seal::Under(frasil_keys::names::RotationSet::single(event.id()));
        draft.body = visible.encode();
        return draft.sign(&signer);
    }
    panic!("the team has an event that does not rotate");
}

/// Bob is back in the team and writes `BACK`; device 3 writes after him
/// in the same document, and each device of `members` accepts both. Then
/// device `by` signs an event of the team that no replica can open, and
/// every device receives it. Gives Bob's unit, device 3's and the event.
async fn back_then_sealed_by(
    s: &Scene,
    members: &[usize],
    by: usize,
) -> (EventId, EventId, EventId) {
    let all = s.all();
    let back = write(s.at(BOB), s.above, &s.doc, "BACK ").await;
    s.exchange(&all).await;
    let after = write(s.at(3), s.above, &s.doc, "AFTER ").await;
    s.exchange(&all).await;
    assert_eq!(
        classes(s, members, back).await,
        vec!["Valid"; members.len()]
    );
    let sealed = sealed_by(s, 0, by).await;
    let id = frasil_events::decode(&sealed).unwrap().id();
    s.at(0).ingest(s.team, vec![sealed]).await.unwrap();
    s.exchange(&all).await;
    (back, after, id)
}

/// Whether every device of `at` holds `id` sealed, accepts `back` and
/// `after` and shows both.
async fn kept_through(s: &Scene, at: &[usize], id: EventId, back: EventId, after: EventId) {
    for &i in at {
        assert_eq!(class_of(s.at(i), s.team, id).await, "Sealed", "{i}");
        assert_eq!(class_of(s.at(i), s.above, back).await, "Valid", "{i}");
        assert_eq!(class_of(s.at(i), s.above, after).await, "Valid", "{i}");
        let shown = text(s.at(i), s.above, &s.doc).await;
        assert!(
            shown.contains("BACK") && shown.contains("AFTER"),
            "{i}: {shown}"
        );
    }
}

/// An event of the team that nobody can open, signed by a writer of the
/// team, takes no return away: a writer ends no path (roster.md, 3.11,
/// "Re-entries"; 3.18, "The events that count").
#[tokio::test]
async fn an_unopenable_event_by_a_writer_takes_no_return_away() {
    let s = scene(1, 2, NO_FORGETTING).await;
    returned(&s, false).await;
    let all = s.all();
    let (back, after, id) = back_then_sealed_by(&s, &all, 3).await;
    kept_through(&s, &all, id, back, after).await;
}

/// The same for an event by a reader of the team.
#[tokio::test]
async fn an_unopenable_event_by_a_reader_takes_no_return_away() {
    let mut s = scene(1, 2, NO_FORGETTING).await;
    let reader = device_on(70, &s.clock, frasil::CheckpointPolicy::MANUAL).await;
    grant(s.at(0), &reader.engine, s.team, Level::Read).await;
    s.devs.push(reader);
    let r = s.devs.len() - 1;
    s.exchange(&s.all()).await;
    returned(&s, false).await;
    let members: Vec<usize> = (0..r).collect();
    let (back, after, id) = back_then_sealed_by(&s, &members, r).await;
    kept_through(&s, &members, id, back, after).await;
}

/// The same for an event by a writer removed from the team before it.
#[tokio::test]
async fn an_unopenable_event_by_a_removed_member_takes_no_return_away() {
    let s = scene(1, 3, NO_FORGETTING).await;
    s.remove(0, 4).await;
    s.exchange(&s.all()).await;
    s.upkeep(&s.all(), 4).await;
    returned(&s, false).await;
    let members = [0, 1, 2, 3];
    let (back, after, id) = back_then_sealed_by(&s, &members, 4).await;
    kept_through(&s, &members, id, back, after).await;
}

/// An event of the team that nobody can open, signed by an administrator
/// of the team, or by one lowered to `write` before it, may end Bob's path
/// again: no device counts his return while it holds that event
/// (roster.md, 3.11, "Re-entries"; 3.18, "The events that count"). The
/// team's next checkpoint leaves the event late, and the return counts
/// again; after that checkpoint the lowered administrator's events count
/// no more.
#[tokio::test]
async fn an_unopenable_event_by_an_administrator_holds_the_return_back_until_the_checkpoint() {
    for lowered in [false, true] {
        let s = scene(1, 3, NO_FORGETTING).await;
        let all = s.all();
        if lowered {
            s.at(0)
                .set_level(s.team, MemberRef::device(s.at(1).device_id()), Level::Write)
                .await
                .unwrap();
            s.exchange(&all).await;
            s.upkeep(&all, 4).await;
        }
        returned(&s, false).await;
        let back = write(s.at(BOB), s.above, &s.doc, "BACK ").await;
        s.exchange(&all).await;
        assert_eq!(classes(&s, &all, back).await, ["Valid"; 5], "{lowered}");
        let sealed = sealed_by(&s, 0, 1).await;
        let id = frasil_events::decode(&sealed).unwrap().id();
        s.at(0).ingest(s.team, vec![sealed]).await.unwrap();
        s.exchange(&all).await;
        for i in others(&s) {
            assert_eq!(
                class_of(s.at(i), s.team, id).await,
                "Sealed",
                "{lowered} {i}"
            );
            assert_eq!(
                class_of(s.at(i), s.above, back).await,
                "RefusedAfterResponse",
                "{lowered} {i}"
            );
        }
        // The team's checkpoint, once the devices may sign again (3.18,
        // "The bound").
        top_up(&s, &all, 6, 120).await;
        s.at(0).propose_checkpoint(s.team).await.unwrap();
        for _ in 0..3 {
            for &i in &all {
                let _ = s.at(i).acknowledge_checkpoint(s.team).await;
            }
            s.exchange(&all).await;
        }
        top_up(&s, &all, 6, 1).await;
        for i in others(&s) {
            assert!(in_effect(s.at(i), s.team).await.is_some(), "{lowered} {i}");
            assert_eq!(
                class_of(s.at(i), s.above, back).await,
                "Valid",
                "{lowered} {i}"
            );
        }
        if lowered {
            let again = write(s.at(BOB), s.above, &s.doc, "AGAIN ").await;
            let sealed = sealed_by(&s, 0, 1).await;
            s.at(0).ingest(s.team, vec![sealed]).await.unwrap();
            s.exchange(&all).await;
            for i in others(&s) {
                assert_eq!(class_of(s.at(i), s.above, back).await, "Valid", "{i}");
                assert_eq!(class_of(s.at(i), s.above, again).await, "Valid", "{i}");
            }
        }
    }
}

/// A return that sits behind the event a newcomer cannot open yet: Bob
/// was lowered to `read`, an administrator's removal of another member is
/// left late by the team's checkpoint, and Bob is raised to `write` again
/// by an event that has that removal in its past. The newcomer holds the
/// removal sealed and the return unjudged, so it counts no return of
/// Bob's (roster.md, 3.11, "Re-entries"). It keeps the past above until
/// it can judge Bob's unit (3.15.6), then judges it as every other device
/// does, forgets, and still does after a restart.
#[tokio::test]
async fn a_return_behind_the_event_held_back_counts_after_forgetting_above() {
    let mut s = scene(2, 3, NO_FORGETTING).await;
    let (bob, other) = (3, 5);
    let rest = [0, 1, 2, 4, 5];
    let member = MemberRef::device(s.at(bob).device_id());
    s.at(0)
        .set_level(s.team, member, Level::Read)
        .await
        .unwrap();
    s.exchange(&rest).await;
    s.upkeep_in(&[0], &rest, &s.spaces(), s.above, 4).await;
    // Administrator 1 removes another writer; Alice checkpoints the team
    // without having seen it.
    s.at(1)
        .remove(s.team, MemberRef::device(s.at(other).device_id()))
        .await
        .unwrap();
    s.at(0).propose_checkpoint(s.team).await.unwrap();
    for _ in 0..3 {
        for at in 0..3 {
            for from in 0..3 {
                if at != from {
                    carry(s.at(from), s.at(at), s.team).await;
                }
            }
            let _ = s.at(at).acknowledge_checkpoint(s.team).await;
        }
    }
    for _ in 0..3 {
        s.exchange(&s.all()).await;
    }
    s.upkeep(&s.all(), 4).await;
    // Alice, who holds the late removal by now, raises Bob again.
    s.at(0)
        .set_level(s.team, member, Level::Write)
        .await
        .unwrap();
    s.exchange(&s.all()).await;
    s.upkeep(&[0], 4).await;
    let back = write(s.at(bob), s.above, &s.doc, "BACK ").await;
    s.exchange(&s.all()).await;
    let newcomer = device_on(78, &s.clock, frasil::CheckpointPolicy::MANUAL).await;
    grant(s.at(0), &newcomer.engine, s.team, Level::Write).await;
    s.devs.push(newcomer);
    let g = s.devs.len() - 1;
    let every = s.all();
    for _ in 0..3 {
        s.exchange(&every).await;
    }
    s.upkeep(&every, 4).await;
    assert_eq!(class_of(s.at(0), s.above, back).await, "Valid");
    assert_eq!(
        class_of(s.at(g), s.above, back).await,
        "RefusedAfterResponse",
        "the newcomer holds the late removal sealed, and the return behind it"
    );
    s.at(0).propose_checkpoint(s.above).await.unwrap();
    let _ = s.at(0).acknowledge_checkpoint(s.above).await;
    for _ in 0..3 {
        for &i in &every[1..] {
            carry(s.at(0), s.at(i), s.above).await;
            let _ = s.at(i).acknowledge_checkpoint(s.above).await;
            carry(s.at(i), s.at(0), s.above).await;
        }
    }
    assert!(in_effect(s.at(g), s.above).await.is_some());
    assert_eq!(
        s.at(g).forget_before_checkpoint(s.above).await.unwrap(),
        0,
        "the past above is kept while Bob's unit waits for the key"
    );
    top_up(&s, &every, 12, 1).await;
    top_up(&s, &every, 6, 120).await;
    assert!(in_effect(s.at(g), s.team).await.is_some());
    assert_eq!(class_of(s.at(g), s.above, back).await, "Valid");
    assert!(s.at(g).forget_before_checkpoint(s.above).await.unwrap() > 0);
    let later = write(s.at(4), s.above, &s.doc, "LATER ").await;
    s.exchange(&every).await;
    s.restart(g).await;
    s.exchange(&every).await;
    assert_eq!(class_of(s.at(g), s.above, back).await, "Valid");
    assert_eq!(class_of(s.at(g), s.above, later).await, "Valid");
    let shown = text(s.at(g), s.above, &s.doc).await;
    assert!(shown.contains("BACK") && shown.contains("LATER"), "{shown}");
}

/// What stays open (roster.md, 3.15.6): a device that holds a grant of
/// its own above is removed from the team after Bob's return, and holds a
/// later change of the team that it can no longer open. It refuses Bob's
/// text from then on, is owed no key, and so forgets the past above with
/// that refusal. Added to the team again, it accepts what Bob and others
/// write from then on, but the refusal of the forgotten past stays, and
/// with it the document shows none of the later text.
#[tokio::test]
async fn a_device_added_back_after_forgetting_above_keeps_refusing_that_past() {
    let s = scene(1, 3, NO_FORGETTING).await;
    let (all, rest, out) = (s.all(), others(&s), 4);
    grant(s.at(0), s.at(out), s.above, Level::Write).await;
    s.exchange(&all).await;
    s.upkeep(&all, 3).await;
    s.remove(0, BOB).await;
    s.exchange(&rest).await;
    s.upkeep_in(&[0], &rest, &s.spaces(), s.above, 4).await;
    grant(s.at(0), s.at(BOB), s.team, Level::Write).await;
    s.exchange(&all).await;
    s.upkeep(&all, 4).await;
    let back = write(s.at(BOB), s.above, &s.doc, "BACK ").await;
    s.exchange(&all).await;
    assert_eq!(classes(&s, &all, back).await, ["Valid"; 5]);
    // Out of the team, with a later change of the team sealed to it.
    s.remove(0, out).await;
    s.exchange(&all).await;
    s.upkeep(&all, 4).await;
    let extra = device_on(77, &s.clock, frasil::CheckpointPolicy::MANUAL).await;
    grant(s.at(0), &extra.engine, s.team, Level::Read).await;
    s.exchange(&all).await;
    s.upkeep(&all, 4).await;
    assert_eq!(
        class_of(s.at(out), s.above, back).await,
        "RefusedAfterResponse"
    );
    s.at(0).propose_checkpoint(s.above).await.unwrap();
    for _ in 0..3 {
        for &i in &all {
            let _ = s.at(i).acknowledge_checkpoint(s.above).await;
        }
        s.exchange(&all).await;
    }
    assert!(in_effect(s.at(out), s.above).await.is_some());
    assert!(
        s.at(out).forget_before_checkpoint(s.above).await.unwrap() > 0,
        "a device out of the team is owed no key there, and forgets"
    );
    // Added to the team again.
    grant(s.at(0), s.at(out), s.team, Level::Write).await;
    s.exchange(&all).await;
    s.upkeep(&all, 4).await;
    top_up(&s, &all, 12, 1).await;
    let again = write(s.at(BOB), s.above, &s.doc, "AGAIN ").await;
    s.exchange(&all).await;
    let later = write(s.at(3), s.above, &s.doc, "LATER ").await;
    s.exchange(&all).await;
    for &i in &rest {
        if i != out {
            assert_eq!(class_of(s.at(i), s.above, back).await, "Valid", "{i}");
            let shown = text(s.at(i), s.above, &s.doc).await;
            assert!(
                shown.contains("BACK") && shown.contains("LATER"),
                "{i}: {shown}"
            );
        }
    }
    assert_eq!(class_of(s.at(out), s.above, again).await, "Valid");
    assert_eq!(class_of(s.at(out), s.above, later).await, "Valid");
    assert_eq!(
        class_of(s.at(out), s.above, back).await,
        "RefusedAfterResponse",
        "the refusal of the forgotten past stays"
    );
    let shown = text(s.at(out), s.above, &s.doc).await;
    assert!(
        !shown.contains("BACK") && !shown.contains("AGAIN") && !shown.contains("LATER"),
        "{shown}"
    );
}
