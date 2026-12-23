//! How often a change judges the other spaces again: a space that reads
//! no other space is judged once, and a chain of grants is judged again
//! level by level, at most once per space a chain of counted grants holds
//! (roster.md, 3.3 Grants of spaces and effective membership).

use crate::advanced::{AdapterRegistry, Engine, Platform};
use frasil_events::EventId;
use frasil_space::graph::MAX_GRANT_DEPTH;
use frasil_space::{HistoryMode, Level, MemberRef, Via};

async fn device() -> Engine {
    Engine::create(
        Platform::memory(),
        &[7; 32],
        AdapterRegistry::with_builtins(),
    )
    .await
    .expect("a device")
    .0
}

async fn carry(from: &Engine, to: &Engine, space: EventId) {
    to.ingest(space, from.events(&space).await).await.unwrap();
}

async fn judged(at: &Engine, spaces: &[EventId]) -> Vec<usize> {
    let mut out = Vec::new();
    for space in spaces {
        out.push(
            at.read(space, crate::replica::Replica::judged)
                .await
                .unwrap(),
        );
    }
    out
}

/// How many more times each space was judged.
fn since(after: &[usize], before: &[usize]) -> Vec<usize> {
    after.iter().zip(before).map(|(a, b)| a - b).collect()
}

async fn grant(by: &Engine, space: EventId, to: &Engine) {
    by.grant_device(
        space,
        to.public_keys().clone(),
        Level::Write,
        HistoryMode::WithHistory,
        Via::Code,
    )
    .await
    .unwrap();
}

/// Spaces drawn first and then named by the order of their IDs: `ranks[i]`
/// is the rank of the `i`-th among them.
async fn spaces_by_rank(by: &Engine, ranks: &[usize]) -> Vec<EventId> {
    let mut drawn = Vec::new();
    for _ in ranks {
        drawn.push(by.create_space().await.unwrap());
    }
    drawn.sort();
    ranks.iter().map(|rank| drawn[*rank]).collect()
}

#[tokio::test]
async fn a_device_whose_spaces_grant_no_space_judges_each_once() {
    // Alice has a person, so that every space is judged again when one
    // changes what it gives others; none grants a space.
    let alice = device().await;
    let bob = device().await;
    alice.make_person(&[7; 32]).await.unwrap();
    let mut spaces = Vec::new();
    for _ in 0..8 {
        let space = alice.create_space().await.unwrap();
        grant(&alice, space, &bob).await;
        bob.follow(space).await;
        carry(&alice, &bob, space).await;
        spaces.push(space);
    }
    for space in &spaces {
        let at_alice = judged(&alice, &spaces).await;
        let at_bob = judged(&bob, &spaces).await;
        // A roster event: what the space gives others changes.
        grant(&alice, *space, &device().await).await;
        carry(&alice, &bob, *space).await;
        for (at, before) in [(&alice, at_alice), (&bob, at_bob)] {
            let more = since(&judged(at, &spaces).await, &before);

            assert!(more.iter().all(|n| *n <= 1), "{more:?}");
        }
    }
}

/// A chain of spaces by `ranks`, from the bottom up, each granting the
/// one below; the bottom one grants Carol and the device that leaves.
/// Alice removes the device, and Carol receives the removal. Returns how
/// many more times each space was judged, at Alice and at Carol.
async fn chain_judged(ranks: &[usize]) -> [Vec<usize>; 2] {
    let alice = device().await;
    let carol = device().await;
    let gone = device().await;
    let chain = spaces_by_rank(&alice, ranks).await;
    grant(&alice, chain[0], &carol).await;
    grant(&alice, chain[0], &gone).await;
    for pair in chain.windows(2) {
        alice
            .grant_space(pair[1], pair[0], Level::Write)
            .await
            .unwrap();
    }
    for space in &chain {
        carol.follow(*space).await;
        carry(&alice, &carol, *space).await;
    }
    let at_alice = judged(&alice, &chain).await;
    let at_carol = judged(&carol, &chain).await;
    alice
        .remove(chain[0], MemberRef::device(gone.device_id()))
        .await
        .unwrap();
    carry(&alice, &carol, chain[0]).await;
    let mut out = [Vec::new(), Vec::new()];
    for (i, (at, before)) in [(&alice, at_alice), (&carol, at_carol)]
        .into_iter()
        .enumerate()
    {
        for space in &chain {
            assert_eq!(
                at.read(space, |r| r.level_of(&gone.device_id()))
                    .await
                    .unwrap(),
                None
            );
        }
        out[i] = since(&judged(at, &chain).await, &before);
    }
    out
}

#[tokio::test]
async fn a_chain_of_grants_is_judged_again_level_by_level() {
    // A grants T, T grants U, U grants V, and the device leaves V. The
    // higher a space, the lower its ID: every space above U is judged
    // first before U changes, and each is judged again at most once per
    // space below it.
    for more in chain_judged(&[3, 2, 1, 0]).await {
        for (level, n) in more.iter().enumerate() {
            assert!(*n <= level + 1, "{more:?}");
        }
        assert!(more[3] > 1, "{more:?}");
    }
    // The higher a space, the higher its ID: each is judged after the one
    // below, once.
    for more in chain_judged(&[0, 1, 2, 3]).await {
        assert_eq!(more, vec![1; 4]);
    }
}

#[tokio::test]
async fn a_list_event_judges_no_space_again_for_what_an_earlier_one_changed() {
    // A grants T, T grants U, U grants V, and V grants Bob's person; the
    // higher a space, the lower its ID. Alice holds them all.
    let alice = device().await;
    let bob = device().await;
    let dora = device().await;
    let chain = spaces_by_rank(&alice, &[3, 2, 1, 0]).await;
    for pair in chain.windows(2) {
        alice
            .grant_space(pair[1], pair[0], Level::Write)
            .await
            .unwrap();
    }
    let person = bob.make_person(&[7; 32]).await.unwrap().person;
    alice
        .receive_list(bob.list_events(&person).await)
        .await
        .unwrap();
    alice
        .grant_person(
            chain[0],
            person,
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    // A roster event: its settle takes what the list events left.
    grant(&alice, chain[3], &device().await).await;
    // Bob's list adds a phone: V reaches it, and each space above V is
    // judged again once, after the one below it.
    let phone = device().await;
    let (keys, proof) = phone.list_keys(&person, &bob.device_id());
    bob.add_device(keys, proof).await.unwrap();
    let before = judged(&alice, &chain).await;
    alice
        .receive_list(bob.list_events(&person).await)
        .await
        .unwrap();
    assert_eq!(
        since(&judged(&alice, &chain).await, &before),
        vec![1, 2, 2, 2]
    );
    for space in &chain {
        assert_eq!(
            alice
                .read(space, |r| r.level_of(&phone.device_id()))
                .await
                .unwrap(),
            Some(Level::Write)
        );
    }
    // A list no space reads, with no settle since: what the phone changed
    // is still recorded for the next settle, and every space was judged
    // after it, so each is judged once.
    let other = dora.make_person(&[7; 32]).await.unwrap().person;
    let before = judged(&alice, &chain).await;
    alice
        .receive_list(dora.list_events(&other).await)
        .await
        .unwrap();
    assert_eq!(since(&judged(&alice, &chain).await, &before), vec![1; 4]);
}

#[tokio::test]
async fn two_spaces_that_grant_each_other_are_judged_a_bounded_number_of_times() {
    for ranks in [[0, 1], [1, 0]] {
        let alice = device().await;
        let carol = device().await;
        let gone = device().await;
        let pair = spaces_by_rank(&alice, &ranks).await;
        let (team, project) = (pair[0], pair[1]);
        grant(&alice, team, &carol).await;
        grant(&alice, team, &gone).await;
        // Bea administers the team and writes in the project. She and
        // Alice each grant one space in the other before either sees the
        // other's grant: a client signs no grant that closes a cycle in its
        // own view (roster.md, 3.3).
        let bea = device().await;
        alice
            .grant_administrator(
                team,
                bea.public_keys().clone(),
                10,
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
        grant(&alice, project, &bea).await;
        for space in &pair {
            bea.follow(*space).await;
            carry(&alice, &bea, *space).await;
        }
        bea.grant_space(team, project, Level::Write).await.unwrap();
        alice
            .grant_space(project, team, Level::Write)
            .await
            .unwrap();
        carry(&bea, &alice, team).await;
        for space in &pair {
            carol.follow(*space).await;
            carry(&alice, &carol, *space).await;
        }
        let at_alice = judged(&alice, &pair).await;
        let at_carol = judged(&carol, &pair).await;
        alice
            .remove(team, MemberRef::device(gone.device_id()))
            .await
            .unwrap();
        carry(&alice, &carol, team).await;
        for (at, before) in [(&alice, at_alice), (&carol, at_carol)] {
            let more = since(&judged(at, &pair).await, &before);

            assert!(more.iter().all(|n| *n <= MAX_GRANT_DEPTH), "{more:?}");
            for space in &pair {
                assert_eq!(
                    at.read(space, |r| r.level_of(&gone.device_id()))
                        .await
                        .unwrap(),
                    None,
                    "ranks {ranks:?}"
                );
            }
        }
    }
}
