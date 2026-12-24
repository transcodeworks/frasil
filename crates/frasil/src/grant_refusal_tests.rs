//! A client signs no grant of a space that would, in its own view, close a
//! cycle or pass the depth (roster.md, 3.3 Grants of spaces and effective
//! membership): it reports `GrantCycle` or `GrantTooDeep` and signs
//! nothing. Two administrators that each grant before seeing the other's
//! grant still close a cycle, which the grant graph then breaks. A grant
//! that does not count in its signer's view seals nothing to the granted
//! space (keys.md, 3.4 Notices and space principals).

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
/// asked for again closes no new cycle: it is refused only because the
/// roster holds the space (`AlreadyMember`, roster.md, 3.6 Authority at
/// the place), which the client checks after the grant graph.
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
        // Both edges are in force: either grant asked for again closes no
        // cycle, and is refused as a grant of a member the roster holds.
        for (x, y) in [(high, low), (low, high)] {
            let signed = events(&alice, x).await;
            assert_eq!(
                alice.grant_space(x, y, Level::Write).await.err(),
                Some(Error::Class("AlreadyMember"))
            );
            assert_eq!(events(&alice, x).await, signed, "nothing is signed");
        }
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

/// A carve-out grants the space it is made under, so one made under the
/// top space of a chain of eight would be a ninth: it is refused before the
/// new space is made, and the device holds no space more. Under the top of
/// a chain of seven it is made.
#[cfg(all(feature = "ext-restricted-spaces", feature = "adapter-loro"))]
#[tokio::test]
async fn a_carve_out_past_the_depth_is_refused_before_its_space_is_made() {
    let clock = clock();
    let alice = device(&clock, 1).await;
    for (length, made) in [(8, false), (7, true)] {
        let chain = spaces(&alice, length).await;
        for i in 0..length - 1 {
            alice
                .grant_space(chain[i + 1], chain[i], Level::Write)
                .await
                .unwrap();
        }
        let top = chain[length - 1];
        let doc = alice.new_document().unwrap();
        alice
            .edit_document(top, &doc, |d| {
                d.get_text("body").insert(0, "hello").unwrap();
            })
            .await
            .unwrap();
        let before = alice.spaces().await.len();
        let carved = alice.create_carve_out(top, doc.stream()).await;
        if made {
            carved.unwrap_or_else(|e| panic!("a chain of {length}: {e}"));
            assert_eq!(alice.spaces().await.len(), before + 1);
        } else {
            assert_eq!(
                carved.map(|c| c.space),
                Err(Error::Class("GrantTooDeep")),
                "a chain of {length}"
            );
            assert_eq!(alice.spaces().await.len(), before, "no space was made");
            for i in 0..length - 1 {
                assert!(counts(&alice, chain[i + 1], chain[i]).await, "edge {i}");
            }
        }
    }
}

/// The space wraps the event `id` of `space` seals, as `device` holds it.
async fn space_wraps(device: &Engine, space: EventId, id: EventId) -> usize {
    device
        .read(&space, |r| {
            let visible = crate::replica::visible(r.event(id).expect("the event")).unwrap();
            visible.deliveries.iter().map(|d| d.space_wraps.len()).sum()
        })
        .await
        .unwrap()
}

/// The rotations of `granted` whose principals are in force in `space`.
async fn in_force(device: &Engine, space: EventId, granted: EventId) -> Vec<EventId> {
    device
        .read(&space, |r| {
            r.principals()
                .iter()
                .filter(|(t, ..)| *t == granted)
                .map(|(_, r, ..)| *r)
                .collect()
        })
        .await
        .unwrap()
}

#[cfg(feature = "ext-unhosted-spaces")]
async fn valid(device: &Engine, space: EventId, id: EventId) -> bool {
    device
        .read(&space, |r| {
            matches!(r.status(&id), Some(frasil_space::Status::Valid(_)))
        })
        .await
        .unwrap()
}

/// Whether `device` derives the current content state of `space` as
/// `holder` has it.
async fn opens_current(holder: &Engine, device: &Engine, space: EventId) -> bool {
    let state = holder
        .read(&space, |r| r.current().cloned())
        .await
        .unwrap()
        .expect("a current state");
    device
        .read(&space, |r| r.state_key(&state).is_some())
        .await
        .unwrap_or(false)
}

/// Alice and Carol administer two spaces and grant each other's beside
/// each other, Alice the lower space in the higher at `read`, Carol the
/// higher in the lower; Ida writes in the lower one only, so she reaches
/// the higher one only through its grant, which does not count. Everyone
/// holds both logs.
struct Beside {
    alice: Engine,
    carol: Engine,
    ida: Engine,
    high: EventId,
    low: EventId,
}

impl Beside {
    async fn new() -> Self {
        let clock = clock();
        let alice = device(&clock, 1).await;
        let carol = device(&clock, 3).await;
        let ida = device(&clock, 8).await;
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
        }
        alice
            .grant_device(
                low,
                ida.public_keys().clone(),
                Level::Write,
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
        let scene = Self {
            alice,
            carol,
            ida,
            high,
            low,
        };
        scene.exchange().await;
        scene
            .alice
            .grant_space(high, low, Level::Read)
            .await
            .unwrap();
        scene
            .carol
            .grant_space(low, high, Level::Write)
            .await
            .unwrap();
        scene.exchange().await;
        assert!(!counts(&scene.alice, high, low).await);
        scene
    }

    async fn exchange(&self) {
        let all = [&self.alice, &self.carol, &self.ida];
        for _ in 0..2 {
            for space in [self.high, self.low] {
                for from in all {
                    for to in all {
                        if !std::ptr::eq(from, to) {
                            carry(from, to, space).await;
                        }
                    }
                }
            }
        }
    }
}

/// A change of the level of a grant that does not count seals nothing to
/// the granted space and is valid at every replica; lowered to `read`, it
/// rotates, and a member that reaches the space only through that grant
/// cannot open the new state.
#[tokio::test]
async fn a_level_change_of_a_grant_that_does_not_count_seals_nothing() {
    let scene = Beside::new().await;
    let (high, low) = (scene.high, scene.low);
    let before = in_force(&scene.alice, high, low).await;
    let all = [
        ("Alice", &scene.alice),
        ("Carol", &scene.carol),
        ("Ida", &scene.ida),
    ];
    for level in [Level::Write, Level::Read] {
        let change = scene
            .alice
            .sign_roster(
                high,
                vec![frasil_space::Change::set_level(
                    frasil_space::MemberRef::space(low.0),
                    level,
                )],
            )
            .await
            .unwrap();
        assert_eq!(
            space_wraps(&scene.alice, high, change).await,
            0,
            "{level:?}"
        );
        assert_eq!(in_force(&scene.alice, high, low).await, before, "{level:?}");
        scene.exchange().await;
        for (name, at) in all {
            // Ida cannot open a rotation of a space she is not in: she holds
            // it unjudged, and voids it nowhere.
            let status = at
                .read(&high, |r| r.status(&change).cloned())
                .await
                .unwrap()
                .expect("held");
            assert!(
                status.is_valid() || (name == "Ida" && !status.judged()),
                "{name}: {level:?}: {status:?}"
            );
        }
        assert!(!counts(&scene.carol, high, low).await);
    }
    assert!(opens_current(&scene.alice, &scene.carol, high).await);
    assert!(
        !opens_current(&scene.alice, &scene.ida, high).await,
        "Ida reaches the higher space only through its grant, which does not count"
    );
}

/// A grant of a space already in force is void at every replica
/// (`AlreadyMember`, roster.md, 3.6 Authority at the place), and would
/// still carry the deliveries of a grant. Over a grant that does not
/// count, the client refuses it as over any other: it signs nothing, and
/// admits no principal there.
#[tokio::test]
async fn a_grant_signed_again_over_a_grant_that_does_not_count_is_refused() {
    let scene = Beside::new().await;
    let (high, low) = (scene.high, scene.low);
    let before = in_force(&scene.alice, high, low).await;
    let signed = events(&scene.alice, high).await;
    assert_eq!(
        scene.alice.grant_space(high, low, Level::Write).await.err(),
        Some(Error::Class("AlreadyMember"))
    );
    assert_eq!(
        events(&scene.alice, high).await,
        signed,
        "nothing is signed"
    );
    assert_eq!(in_force(&scene.alice, high, low).await, before);
}

/// An edge to an unhosted space never counts (`GrantOfReserved`;
/// ext-unhosted-spaces.md), so a grant of one, which is valid, seals
/// nothing to it, with history or from now on: Ida, who writes in the
/// unhosted space only, opens neither granting space's current state.
#[cfg(feature = "ext-unhosted-spaces")]
#[tokio::test]
async fn a_grant_of_an_unhosted_space_seals_nothing_to_it() {
    let clock = clock();
    let alice = device(&clock, 1).await;
    let ida = device(&clock, 8).await;
    let unhosted = alice
        .create_space_as(
            frasil_space::Policy::default(),
            frasil_space::Descriptor {
                kind: frasil_space::DescriptorKind::Unhosted,
                parent: None,
                application: None,
            },
        )
        .await
        .unwrap();
    alice
        .grant_device(
            unhosted,
            ida.public_keys().clone(),
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    carry(&alice, &ida, unhosted).await;
    for history in [HistoryMode::WithHistory, HistoryMode::FromNowOn] {
        let space = alice.create_space().await.unwrap();
        let grant = alice
            .sign_roster(
                space,
                vec![frasil_space::Change::grant(
                    frasil_space::MemberRef::space(unhosted.0),
                    Level::Write,
                    history,
                    Via::None,
                )],
            )
            .await
            .unwrap();
        assert!(valid(&alice, space, grant).await, "{history:?}");
        assert!(!counts(&alice, space, unhosted).await, "{history:?}");
        assert_eq!(space_wraps(&alice, space, grant).await, 0, "{history:?}");
        carry(&alice, &ida, space).await;
        assert!(
            !opens_current(&alice, &ida, space).await,
            "{history:?}: Ida reaches the space only through a grant that does not count"
        );
    }
}
