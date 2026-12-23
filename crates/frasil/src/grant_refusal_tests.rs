//! A client signs no grant of a space that would, in its own view, close a
//! cycle or pass the depth (roster.md, 3.3 Grants of spaces and effective
//! membership): it reports `GrantCycle` or `GrantTooDeep` and signs
//! nothing. Two administrators that each grant before seeing the other's
//! grant still close a cycle, which the grant graph then breaks.

use crate::Error;
use crate::advanced::{AdapterRegistry, Engine, ManualClock, Platform};
use frasil_events::EventId;
use frasil_space::{HistoryMode, Level, Via};
use std::sync::Arc;

async fn device(clock: &Arc<ManualClock>, key: u8) -> Engine {
    let platform = Platform::memory().with_clock(clock.clone());
    let (engine, _) = Engine::create(platform, &[key; 32], AdapterRegistry::with_builtins())
        .await
        .expect("a device");
    engine.set_checkpoint_policy(crate::CheckpointPolicy::MANUAL.forgetting(false));
    engine
}

fn clock() -> Arc<ManualClock> {
    Arc::new(ManualClock::new(1_000, Some(1_800_000_000)))
}

/// `to` takes every event and object of `space` that `from` holds.
async fn carry(from: &Engine, to: &Engine, space: EventId) {
    to.follow(space).await;
    let _ = to.ingest(space, from.events(&space).await).await;
    for locator in to.missing_objects(&space).await {
        if let Some(object) = from.stored_object(&space, &locator).await {
            let _ = to.receive_object(space, &locator, &object).await;
        }
    }
}

/// `count` spaces made by `by`, ordered by ID, lowest first.
async fn spaces(by: &Engine, count: usize) -> Vec<EventId> {
    let mut out = Vec::new();
    for _ in 0..count {
        out.push(by.create_space().await.unwrap());
    }
    out.sort();
    out
}

async fn events(device: &Engine, space: EventId) -> usize {
    device.events(&space).await.len()
}

/// Whether `space` grants `granted` over an edge that counts at `device`.
async fn counts(device: &Engine, space: EventId, granted: EventId) -> bool {
    device
        .read(&space, |r| r.counts_grant(&granted))
        .await
        .unwrap()
}

/// A space grants another, and the same device, which holds both rosters,
/// is refused the grant back, whichever of the two has the higher ID.
#[tokio::test]
async fn a_device_refuses_to_grant_back_a_space_that_grants_it() {
    for granter_high in [true, false] {
        let clock = clock();
        let alice = device(&clock, 1).await;
        let pair = spaces(&alice, 2).await;
        let (h, l) = if granter_high {
            (pair[1], pair[0])
        } else {
            (pair[0], pair[1])
        };
        alice.grant_space(h, l, Level::Write).await.unwrap();
        let before = events(&alice, l).await;
        let refused = alice.grant_space(l, h, Level::Write).await;
        assert_eq!(
            refused,
            Err(Error::Class("GrantCycle")),
            "granter high: {granter_high}"
        );
        assert_eq!(events(&alice, l).await, before, "nothing was signed");
        assert!(counts(&alice, h, l).await, "the first grant still counts");
    }
}

/// A space is never granted to itself: that edge never counts.
#[tokio::test]
async fn a_device_refuses_to_grant_a_space_to_itself() {
    let clock = clock();
    let alice = device(&clock, 1).await;
    let space = alice.create_space().await.unwrap();
    assert_eq!(
        alice.grant_space(space, space, Level::Write).await,
        Err(Error::Class("GrantCycle"))
    );
}

/// Three spaces that grant one another in a chain: the grant that would
/// close the circle is refused, whatever the order of their IDs.
#[tokio::test]
async fn a_device_refuses_to_close_a_cycle_of_three() {
    let orders: [[usize; 3]; 6] = [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ];
    for order in orders {
        let clock = clock();
        let alice = device(&clock, 1).await;
        let drawn = spaces(&alice, 3).await;
        let [a, b, c] = order.map(|rank| drawn[rank]);
        // a grants b, b grants c: c's members reach a.
        alice.grant_space(a, b, Level::Write).await.unwrap();
        alice.grant_space(b, c, Level::Write).await.unwrap();
        let before = events(&alice, c).await;
        assert_eq!(
            alice.grant_space(c, a, Level::Write).await,
            Err(Error::Class("GrantCycle")),
            "{order:?}"
        );
        assert_eq!(events(&alice, c).await, before, "{order:?}");
        assert!(counts(&alice, a, b).await && counts(&alice, b, c).await);
    }
}

/// Two administrators of both spaces, each granting one in the other
/// before it sees the other's grant, close a cycle: neither saw it, so
/// both sign. Once each holds both grants, the grant by the space with the
/// higher ID does not count at either, and the other does. A grant of it
/// signed again is no new cycle, and is signed.
#[tokio::test]
async fn two_administrators_beside_each_other_still_close_a_cycle() {
    for alice_grants_high in [true, false] {
        let clock = clock();
        let alice = device(&clock, 1).await;
        let carol = device(&clock, 3).await;
        let pair = spaces(&alice, 2).await;
        let (low, high) = (pair[0], pair[1]);
        for space in pair.iter().copied() {
            alice
                .grant_administrator(
                    space,
                    carol.public_keys().clone(),
                    10,
                    HistoryMode::WithHistory,
                    Via::Code,
                )
                .await
                .unwrap();
            carry(&alice, &carol, space).await;
        }
        let (x, y) = if alice_grants_high {
            (high, low)
        } else {
            (low, high)
        };
        alice.grant_space(x, y, Level::Write).await.unwrap();
        carol.grant_space(y, x, Level::Write).await.unwrap();
        for space in pair.iter().copied() {
            carry(&alice, &carol, space).await;
            carry(&carol, &alice, space).await;
        }
        for (name, at) in [("Alice", &alice), ("Carol", &carol)] {
            assert!(
                !counts(at, high, low).await,
                "{name}: the higher space's grant does not count"
            );
            assert!(
                counts(at, low, high).await,
                "{name}: the lower space's grant counts"
            );
        }
        // Both edges are in force: signing either grant again closes no
        // cycle.
        alice.grant_space(high, low, Level::Write).await.unwrap();
        alice.grant_space(low, high, Level::Write).await.unwrap();
    }
}

/// A chain of spaces, each granting the one below it: the grant that would
/// make a ninth space on the chain is refused at either end, and the one
/// that makes the eighth is signed.
#[tokio::test]
async fn a_device_refuses_a_grant_past_the_depth() {
    let clock = clock();
    let alice = device(&clock, 1).await;
    // Drawn in one go and shuffled by a fixed step, so that the chain's
    // order is not the order of the IDs.
    let drawn = spaces(&alice, 10).await;
    let chain: Vec<EventId> = (0..10).map(|i| drawn[(i * 3) % 10]).collect();
    // chain[i + 1] grants chain[i]: eight spaces, chain[0] to chain[7].
    for i in 0..7 {
        alice
            .grant_space(chain[i + 1], chain[i], Level::Write)
            .await
            .unwrap_or_else(|e| panic!("grant {i}: {e}"));
    }
    let top = events(&alice, chain[8]).await;
    assert_eq!(
        alice.grant_space(chain[8], chain[7], Level::Write).await,
        Err(Error::Class("GrantTooDeep")),
        "a ninth space above"
    );
    assert_eq!(events(&alice, chain[8]).await, top);
    let bottom = events(&alice, chain[0]).await;
    assert_eq!(
        alice.grant_space(chain[0], chain[9], Level::Write).await,
        Err(Error::Class("GrantTooDeep")),
        "a ninth space below"
    );
    assert_eq!(events(&alice, chain[0]).await, bottom);
    for i in 0..7 {
        assert!(counts(&alice, chain[i + 1], chain[i]).await, "edge {i}");
    }
    // Shorter by one, the chain takes the ninth space again.
    alice
        .remove(chain[1], frasil_space::MemberRef::space(chain[0].0))
        .await
        .unwrap();
    alice
        .grant_space(chain[8], chain[7], Level::Write)
        .await
        .unwrap();
}
