//! A space that grants another is judged on that space's current state,
//! whatever the order of their IDs: its effective membership holds the
//! devices that reach the granted space as the replica holds its log
//! (roster.md, 3.3 Grants of spaces and effective membership), at every
//! level of a chain of grants.
//!
//! Names: a chain of spaces, each granting the one below it at `write`.
//! The bottom one grants Carol and the device that leaves; Alice made
//! them all.
#![cfg(feature = "adapter-loro")]

use frasil::advanced::{AdapterRegistry, Engine, Platform};
use frasil_events::EventId;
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

/// The level the device has in each space of `chain` at `at`.
async fn levels(at: &Engine, chain: &[EventId], device: &Engine) -> Vec<Option<Level>> {
    let mut out = Vec::new();
    for space in chain {
        out.push(
            at.read(space, |r| r.level_of(&device.device_id()))
                .await
                .unwrap(),
        );
    }
    out
}

/// Makes a chain of `ranks.len()` spaces, from the bottom up, where
/// `ranks[i]` is the rank of the `i`-th space among their IDs: the spaces
/// are drawn first, then named by the order of their IDs, so no space is
/// drawn again. Then Alice removes the device from the bottom space, and
/// Carol receives the removal. Returns the levels the device has in each
/// space at Alice and at Carol, before the removal (at Alice) and after.
async fn chain(ranks: &[usize]) -> [Vec<Option<Level>>; 3] {
    let alice = device().await;
    let carol = device().await;
    let gone = device().await;
    let mut drawn = Vec::new();
    for _ in ranks {
        drawn.push(alice.create_space().await.unwrap());
    }
    drawn.sort();
    let spaces: Vec<EventId> = ranks.iter().map(|rank| drawn[*rank]).collect();
    for member in [&carol, &gone] {
        alice
            .grant_device(
                spaces[0],
                member.public_keys().clone(),
                Level::Write,
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
    }
    for pair in spaces.windows(2) {
        alice
            .grant_space(pair[1], pair[0], Level::Write)
            .await
            .unwrap();
    }
    for space in &spaces {
        carol.follow(*space).await;
        carry(&alice, &carol, *space).await;
    }
    let before = levels(&alice, &spaces, &gone).await;
    alice
        .remove(spaces[0], MemberRef::device(gone.device_id()))
        .await
        .unwrap();
    carry(&alice, &carol, spaces[0]).await;
    [
        before,
        levels(&alice, &spaces, &gone).await,
        levels(&carol, &spaces, &gone).await,
    ]
}

/// The orders among `orders` in which a device that left the bottom space
/// still has a level in a space of the chain, at Alice or at Carol, with
/// the levels each holds.
async fn still_reached(orders: &[&[usize]]) -> Vec<String> {
    let mut out = Vec::new();
    for ranks in orders {
        let [before, alice, carol] = chain(ranks).await;
        assert_eq!(before, vec![Some(Level::Write); ranks.len()], "{ranks:?}");
        let none = vec![None; ranks.len()];
        if alice != none || carol != none {
            out.push(format!("{ranks:?}: at Alice {alice:?}, at Carol {carol:?}"));
        }
    }
    out
}

/// Makes a chain by `ranks` as [`chain`] does, but the bottom space
/// grants a newcomer, who then takes the logs from the top down, the
/// bottom space last: until then it holds no key of any of them. Returns
/// the newcomer's level in each space at its own device.
async fn newcomer(ranks: &[usize]) -> Vec<Option<Level>> {
    let alice = device().await;
    let new = device().await;
    let mut drawn = Vec::new();
    for _ in ranks {
        drawn.push(alice.create_space().await.unwrap());
    }
    drawn.sort();
    let spaces: Vec<EventId> = ranks.iter().map(|rank| drawn[*rank]).collect();
    for pair in spaces.windows(2) {
        alice
            .grant_space(pair[1], pair[0], Level::Write)
            .await
            .unwrap();
    }
    alice
        .grant_device(
            spaces[0],
            new.public_keys().clone(),
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    for space in spaces.iter().rev() {
        new.follow(*space).await;
        carry(&alice, &new, *space).await;
    }
    levels(&new, &spaces, &new).await
}

#[tokio::test]
async fn a_newcomer_opens_every_level_of_a_chain_whatever_the_order_of_their_ids() {
    // The spaces above the bottom one open with the keys of the space
    // below, which the newcomer takes in the same pass: a space it could
    // not open yet is judged again once the space below has opened.
    let orders: [&[usize]; 5] = [
        &[2, 1, 0],
        &[0, 1, 2],
        &[1, 0, 2],
        &[3, 2, 1, 0],
        &[2, 3, 0, 1],
    ];
    let mut closed = Vec::new();
    for ranks in orders {
        let levels = newcomer(ranks).await;
        if levels != vec![Some(Level::Write); ranks.len()] {
            closed.push(format!("{ranks:?}: {levels:?}"));
        }
    }
    assert_eq!(closed, Vec::<String>::new());
}

#[tokio::test]
async fn a_space_reads_the_team_it_grants_as_it_is_now_whatever_the_order_of_their_ids() {
    // A grants T, T grants U, and the device leaves U. In the orders where
    // A's ID sorts before T's, A is judged before T in the same pass.
    let orders: [&[usize]; 6] = [
        &[1, 2, 0],
        &[0, 2, 1],
        &[0, 1, 2],
        &[1, 0, 2],
        &[2, 0, 1],
        &[2, 1, 0],
    ];
    assert_eq!(still_reached(&orders).await, Vec::<String>::new());
}

#[tokio::test]
async fn every_level_of_a_chain_of_three_grants_reads_the_one_below_as_it_is_now() {
    // A grants T, T grants U, U grants V, and the device leaves V. In the
    // first order, the higher a space, the lower its ID: each is judged
    // before the space it grants.
    let orders: [&[usize]; 3] = [&[3, 2, 1, 0], &[0, 1, 2, 3], &[2, 3, 0, 1]];
    assert_eq!(still_reached(&orders).await, Vec::<String>::new());
}
