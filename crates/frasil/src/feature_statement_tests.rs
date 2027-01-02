//! A device's own feature statements (units.md, 3.11 "Feature
//! statements"): it writes one with its next unit in a space, just before
//! it, when its latest statement there does not state the features this
//! build implements; once per change, never re-submitted, and again only
//! once it no longer holds its latest. Other devices read it, and
//! [`Space::device_features`](crate::Space::device_features) lists what
//! each device states.

use crate::checkpoints::CheckpointPolicy;
use crate::{Device, DeviceFeatures, Options, Storage, UpdateState};
use frasil_events::EventId;
use frasil_space::{HistoryMode, Level, Via};
use frasil_units::features::{ADMINISTRATOR_SLOTS, FOR_TESTS, Feature, FeatureStatement};
use frasil_units::types;

/// A device whose checkpoints and forgetting happen only when a test asks.
async fn device(key: u8) -> Device {
    let device = Device::open_with(Storage::Memory, &[key; 32], Options::new().never_restored())
        .await
        .expect("a device");
    device
        .engine()
        .set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
    device
}

/// Hands `to` every event `from` holds in `space`, and the objects they
/// name that `to` misses.
async fn carry(from: &Device, to: &Device, space: EventId) {
    let (from, to) = (from.engine(), to.engine());
    to.follow(space).await;
    to.ingest(space, from.events(&space).await).await.unwrap();
    for locator in to.missing_objects(&space).await {
        if let Some(stored) = from.stored_object(&space, &locator).await {
            to.receive_object(space, &locator, &stored).await.unwrap();
        }
    }
}

/// Alice's space, with each of `others` granted its level (an
/// administrator at rank 10) and holding all of it.
async fn shared(alice: &Device, others: &[(&Device, Level)]) -> EventId {
    let space = alice.engine().create_space().await.unwrap();
    for (other, level) in others {
        alice
            .engine()
            .grant_device_at(
                space,
                other.engine().public_keys().clone(),
                *level,
                (*level == Level::Administer).then_some(10),
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
    }
    for (other, _) in others {
        carry(alice, other, space).await;
    }
    space
}

/// Appends `text` to the document, and returns the unit that holds it.
async fn edit(
    device: &Device,
    space: EventId,
    doc: &frasil_units::stream::Opening,
    text: &str,
) -> EventId {
    device
        .engine()
        .edit_document(space, doc, |d| {
            let body = d.get_text("body");
            let _ = body.insert(body.len_unicode(), text);
        })
        .await
        .unwrap()
}

/// The features this build implements, as `device` counts them.
async fn implemented(device: &Device) -> Vec<Feature> {
    device.engine().lock().await.later.implemented().to_vec()
}

/// `device`'s own feature statement units in `space`, by `seq`: each
/// unit's ID and what its key 1 states.
async fn own_statements(device: &Device, space: EventId) -> Vec<(EventId, Option<Vec<Feature>>)> {
    let me = device.engine().device_id();
    let mut own: Vec<(u64, EventId, Option<Vec<Feature>>)> = device
        .engine()
        .read(&space, |r| {
            r.feature_statements()
                .into_iter()
                .filter(|(_, statement)| statement.device == me)
                .map(|(id, statement)| (statement.seq, id, statement.has))
                .collect()
        })
        .await
        .unwrap();
    own.sort_unstable_by_key(|(seq, _, _)| *seq);
    own.into_iter().map(|(_, id, has)| (id, has)).collect()
}

/// What `at` lists of each device's features in `space`, through the engine
/// and through the space, which agree.
async fn listed(at: &Device, space: EventId) -> Vec<DeviceFeatures> {
    let engine = at.engine().device_features(&space).await.unwrap();
    let public = at
        .space(crate::SpaceId::of(space))
        .await
        .unwrap()
        .device_features()
        .await
        .unwrap();
    assert_eq!(engine, public, "the engine and the space agree");
    public
}

/// What `at` lists that `of` states in `space`.
async fn stated(at: &Device, space: EventId, of: &Device) -> Option<Vec<Feature>> {
    listed(at, space)
        .await
        .into_iter()
        .find(|listed| listed.device == of.id())
        .expect("the device reaches the space")
        .stated
}

/// Whether `id` is valid at `device`.
async fn valid(device: &Device, space: EventId, id: EventId) -> bool {
    device
        .engine()
        .read(&space, |r| r.status(&id).is_some_and(|s| s.is_valid()))
        .await
        .unwrap()
}

/// The event of `id` as `device` holds it.
async fn event(device: &Device, space: EventId, id: EventId) -> frasil_events::Event {
    device
        .engine()
        .read(&space, |r| r.event(id).cloned())
        .await
        .unwrap()
        .expect("held")
}

/// A device states the features it implements with its first unit in a
/// space, just before it, in key 1 alone, and with no unit after while
/// they stay the same. Opening the space, being granted it, and space
/// events write none; a member at `read` writes none. Every other device
/// reads the statement and lists it, and nothing else changes: the units
/// are valid, and no update is needed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_device_states_its_features_with_its_first_unit_once() {
    let alice = device(60).await;
    let bob = device(61).await;
    let carol = device(62).await;
    let space = shared(&alice, &[(&bob, Level::Write), (&carol, Level::Read)]).await;
    let features = implemented(&bob).await;
    for device in [&alice, &bob, &carol] {
        assert_eq!(own_statements(device, space).await, [], "none yet");
    }
    assert!(
        listed(&alice, space)
            .await
            .iter()
            .all(|listed| listed.stated.is_none() && listed.missing.is_empty()),
        "nobody states anything before a unit, and nothing is needed"
    );

    let doc = bob.engine().new_document().unwrap();
    let first = edit(&bob, space, &doc, "a").await;
    let own = own_statements(&bob, space).await;
    assert_eq!(own.len(), 1, "one statement with the first unit");
    let (statement, has) = own[0].clone();
    assert_eq!(has, Some(features.clone()));
    assert_eq!(
        event(&bob, space, first).await.prev(),
        Some(statement),
        "the unit follows the statement unit"
    );
    let content = bob
        .engine()
        .read(&space, |r| {
            r.judged_system_units_split([statement], types::FEATURES).0
        })
        .await
        .unwrap();
    assert_eq!(
        content,
        [(
            statement,
            FeatureStatement {
                has: Some(features.clone()),
                needs: Vec::new(),
            }
            .encode()
        )],
        "key 1 alone"
    );

    for _ in 0..3 {
        edit(&bob, space, &doc, "b").await;
    }
    assert_eq!(own_statements(&bob, space).await.len(), 1, "not again");

    for device in [&alice, &carol] {
        carry(&bob, device, space).await;
        assert!(valid(device, space, statement).await);
        assert!(valid(device, space, first).await);
        assert_eq!(stated(device, space, &bob).await, Some(features.clone()));
        assert_eq!(stated(device, space, &alice).await, None);
        assert_eq!(stated(device, space, &carol).await, None);
        assert_eq!(
            device.engine().update_state(&space).await.unwrap(),
            UpdateState::default()
        );
    }
    let levels: Vec<(crate::MemberId, Level)> = listed(&alice, space)
        .await
        .into_iter()
        .map(|listed| (listed.device, listed.level))
        .collect();
    let mut expected = vec![
        (alice.id(), Level::Administer),
        (bob.id(), Level::Write),
        (carol.id(), Level::Read),
    ];
    expected.sort();
    assert_eq!(levels, expected, "every device that reaches the space");

    // The administrator states its own with its first unit, and the
    // member at `read` still writes none.
    edit(&alice, space, &doc, "c").await;
    carry(&alice, &bob, space).await;
    carry(&alice, &carol, space).await;
    assert_eq!(stated(&bob, space, &alice).await, Some(features.clone()));
    assert_eq!(own_statements(&carol, space).await, []);
    assert_eq!(stated(&bob, space, &carol).await, None);
}

/// A change of the features a build implements makes one more statement,
/// with the next unit, and the others read the new one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_of_features_writes_one_more_statement() {
    let alice = device(63).await;
    let bob = device(64).await;
    let space = shared(&alice, &[(&bob, Level::Write)]).await;
    let doc = bob.engine().new_document().unwrap();
    edit(&bob, space, &doc, "a").await;
    let before = implemented(&bob).await;
    bob.engine().lock().await.later.implement(FOR_TESTS);
    let after = implemented(&bob).await;
    assert_ne!(before, after);
    // Nothing is written until the next unit.
    assert_eq!(own_statements(&bob, space).await.len(), 1);
    for _ in 0..3 {
        edit(&bob, space, &doc, "b").await;
    }
    let own = own_statements(&bob, space).await;
    let has: Vec<Option<Vec<Feature>>> = own.iter().map(|(_, has)| has.clone()).collect();
    assert_eq!(has, [Some(before), Some(after.clone())]);
    carry(&bob, &alice, space).await;
    assert_eq!(stated(&alice, space, &bob).await, Some(after));
    assert_eq!(
        alice.engine().update_state(&space).await.unwrap(),
        UpdateState::default(),
        "a statement of what a device implements needs nothing"
    );
}

/// A statement unit a checkpoint made late still counts, is not
/// re-submitted, and is not written again while the device holds it: of
/// the administrator's late units, the edit alone is re-submitted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_statement_is_not_resubmitted_nor_written_again() {
    let alice = device(65).await;
    let carol = device(66).await;
    let space = shared(&alice, &[(&carol, Level::Administer)]).await;
    let doc = alice.engine().new_document().unwrap();
    edit(&alice, space, &doc, "a").await;
    carry(&alice, &carol, space).await;
    let edited = edit(&carol, space, &doc, "b").await;
    let own = own_statements(&carol, space).await;
    assert_eq!(own.len(), 1);
    let statement = own[0].0;
    alice.engine().propose_checkpoint(space).await.unwrap();
    carry(&carol, &alice, space).await;
    carry(&alice, &carol, space).await;
    // Carol's vote: anything she writes after the checkpoint.
    edit(&carol, space, &doc, "c").await;
    carry(&carol, &alice, space).await;
    carry(&alice, &carol, space).await;
    for device in [&alice, &carol] {
        let class = device
            .engine()
            .read(&space, |r| {
                r.status(&statement)
                    .and_then(|s| s.class())
                    .map(frasil_base::errors::Class::name)
            })
            .await
            .unwrap();
        assert_eq!(class, Some("Late"), "the checkpoint makes it late");
    }
    carol.engine().resubmit_late_units(space).await.unwrap();
    let me = carol.engine().device_id();
    let left: Vec<(EventId, String)> = carol
        .engine()
        .read(&space, |r| {
            r.late_units_to_resubmit(&me, None)
                .into_iter()
                .flat_map(|late| {
                    let type_ = late.inner.type_.clone();
                    late.inner
                        .resubmits
                        .into_iter()
                        .map(move |id| (id, type_.clone()))
                })
                .collect()
        })
        .await
        .unwrap();
    assert!(
        left.contains(&(statement, types::FEATURES.to_owned())),
        "the statement is left: {left:?}"
    );
    assert!(!left.iter().any(|(id, _)| *id == edited), "{left:?}");
    assert_eq!(
        own_statements(&carol, space).await,
        own,
        "no other statement"
    );
    carry(&carol, &alice, space).await;
    let features = implemented(&carol).await;
    assert_eq!(stated(&alice, space, &carol).await, Some(features));
}

/// A device writes its statement again only when its latest one held in
/// the space no longer states its features: not after forgetting the past
/// before a checkpoint, which keeps units; not after a restart, which reads
/// its chain; and not after it forgets the space and holds it again, when
/// its statement comes back with the space's events.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_held_statement_is_not_written_again() {
    let dir = std::env::temp_dir().join(format!("frasil-own-features-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let open = || async {
        let device = Device::open_with(
            Storage::directory(&dir),
            &[69; 32],
            Options::new().never_restored(),
        )
        .await
        .unwrap();
        device
            .engine()
            .set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
        device
    };
    let alice = device(67).await;
    let bob = open().await;
    let space = shared(&alice, &[(&bob, Level::Write)]).await;
    let doc = alice.engine().new_document().unwrap();
    edit(&alice, space, &doc, "a").await;
    carry(&alice, &bob, space).await;
    edit(&bob, space, &doc, "b").await;
    let first = own_statements(&bob, space).await;
    assert_eq!(first.len(), 1);

    // Forgetting the past before a checkpoint keeps the unit.
    carry(&bob, &alice, space).await;
    alice.engine().propose_checkpoint(space).await.unwrap();
    carry(&alice, &bob, space).await;
    let dropped = bob.engine().forget_before_checkpoint(space).await.unwrap();
    assert!(dropped > 0);
    assert_eq!(own_statements(&bob, space).await, first);
    edit(&bob, space, &doc, "c").await;
    assert_eq!(own_statements(&bob, space).await, first, "after forgetting");

    // A restart reads it from the chain.
    bob.close().await.unwrap();
    let bob = open().await;
    edit(&bob, space, &doc, "d").await;
    assert_eq!(own_statements(&bob, space).await, first, "after a restart");

    // Forgetting the space, then holding it again with its history.
    carry(&bob, &alice, space).await;
    bob.engine().forget_space(&space).await.unwrap();
    carry(&alice, &bob, space).await;
    assert_eq!(own_statements(&bob, space).await, first, "it came back");
    edit(&bob, space, &doc, "e").await;
    assert_eq!(own_statements(&bob, space).await, first, "held again");
    carry(&bob, &alice, space).await;
    assert_eq!(
        stated(&alice, space, &bob).await,
        first[0].1.clone(),
        "the others read the one statement"
    );
    bob.close().await.unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

/// A device's own statement repeats the needs its latest statement names:
/// an administrator's need, written in a statement that does not state
/// this build's features, stands when the device's statement follows with
/// its next unit, until the administrator writes a statement without it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_devices_own_statement_withdraws_no_need() {
    let alice = device(70).await;
    let bob = device(71).await;
    let space = shared(&alice, &[(&bob, Level::Write)]).await;
    let features = implemented(&alice).await;
    let need = FeatureStatement {
        has: None,
        needs: vec![FOR_TESTS],
    };
    alice
        .engine()
        .write_system(space, types::FEATURES, need.encode())
        .await
        .unwrap();
    carry(&alice, &bob, space).await;
    let soon = bob.engine().update_state(&space).await.unwrap();
    assert_eq!(soon.missing, [FOR_TESTS]);
    assert_eq!(soon.asked_by, [alice.id()]);

    let doc = alice.engine().new_document().unwrap();
    edit(&alice, space, &doc, "a").await;
    let own = own_statements(&alice, space).await;
    let has: Vec<Option<Vec<Feature>>> = own.iter().map(|(_, has)| has.clone()).collect();
    assert_eq!(has, [None, Some(features.clone())], "her own follows");
    let content = alice
        .engine()
        .read(&space, |r| {
            r.judged_system_units_split([own[1].0], types::FEATURES).0
        })
        .await
        .unwrap();
    assert_eq!(
        content,
        [(
            own[1].0,
            FeatureStatement {
                has: Some(features.clone()),
                needs: vec![FOR_TESTS],
            }
            .encode()
        )],
        "with the need her statement before it names"
    );
    carry(&alice, &bob, space).await;
    assert_eq!(bob.engine().update_state(&space).await.unwrap(), soon);
    assert_eq!(stated(&bob, space, &alice).await, Some(features.clone()));

    // She withdraws it herself, and her device writes nothing after.
    let without = FeatureStatement {
        has: Some(features),
        needs: Vec::new(),
    };
    alice
        .engine()
        .write_system(space, types::FEATURES, without.encode())
        .await
        .unwrap();
    edit(&alice, space, &doc, "b").await;
    assert_eq!(own_statements(&alice, space).await.len(), 3);
    carry(&alice, &bob, space).await;
    assert_eq!(
        bob.engine().update_state(&space).await.unwrap(),
        UpdateState::default()
    );
}

/// A device that holds a space again before the units of its own chain
/// come back writes units that wait for them. Its statement goes with the
/// first of those and with no later one: a statement that waits counts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_statement_that_waits_for_the_devices_chain_is_not_written_again() {
    let alice = device(72).await;
    let bob = device(73).await;
    let space = shared(&alice, &[(&bob, Level::Write)]).await;
    let before = alice.engine().events(&space).await;
    let doc = bob.engine().new_document().unwrap();
    edit(&bob, space, &doc, "a").await;
    let first = own_statements(&bob, space).await;
    assert_eq!(first.len(), 1);
    carry(&bob, &alice, space).await;

    // Bob holds the space again as it was before he wrote.
    bob.engine().forget_space(&space).await.unwrap();
    bob.engine().follow(space).await;
    bob.engine().ingest(space, before).await.unwrap();
    assert_eq!(own_statements(&bob, space).await, []);
    let me = bob.engine().device_id();
    for _ in 0..3 {
        let unit = edit(&bob, space, &doc, "b").await;
        let (pending, waiting) = bob
            .engine()
            .read(&space, move |r| {
                (r.is_pending(&unit), r.pending_feature_statements(&me).len())
            })
            .await
            .unwrap();
        assert!(pending, "his unit waits for his chain");
        assert_eq!(waiting, 1, "one statement, with the first");
    }

    // His chain comes back: the statement he lost, and the one he wrote
    // while he did not hold it.
    carry(&alice, &bob, space).await;
    let own = own_statements(&bob, space).await;
    assert_eq!(own.len(), 2);
    assert_eq!(own[0], first[0]);
    edit(&bob, space, &doc, "c").await;
    assert_eq!(own_statements(&bob, space).await, own);
}

/// What `at` lists as missing of `of` in `space`.
async fn missing(at: &Device, space: EventId, of: &Device) -> Vec<Feature> {
    listed(at, space)
        .await
        .into_iter()
        .find(|listed| listed.device == of.id())
        .expect("the device reaches the space")
        .missing
}

/// Each device listed carries the features the space is going to need that
/// its latest statement leaves out: all of them for a device that states
/// nothing, none once it states them. Only an administrator's needs count,
/// and a device that confirms leaves the list of those not ready while the
/// need stands; the update state on its side clears as its build gains the
/// feature.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_device_listed_carries_what_it_lacks_of_the_spaces_needs() {
    let alice = device(77).await;
    let bob = device(78).await;
    let carol = device(79).await;
    let dave = device(80).await;
    let space = shared(
        &alice,
        &[
            (&bob, Level::Write),
            (&carol, Level::Write),
            (&dave, Level::Write),
        ],
    )
    .await;
    let features = implemented(&bob).await;
    assert!(features.contains(&ADMINISTRATOR_SLOTS));
    assert!(!features.contains(&FOR_TESTS));
    let doc = bob.engine().new_document().unwrap();
    edit(&bob, space, &doc, "a").await;
    carry(&bob, &alice, space).await;

    // Alice announces two needs: one every build has, one none has. Dave,
    // a writer, announces one too, which counts for nothing.
    alice
        .engine()
        .write_system(
            space,
            types::FEATURES,
            FeatureStatement {
                has: Some(features.clone()),
                needs: vec![ADMINISTRATOR_SLOTS, FOR_TESTS],
            }
            .encode(),
        )
        .await
        .unwrap();
    dave.engine()
        .write_system(
            space,
            types::FEATURES,
            FeatureStatement {
                has: Some(features.clone()),
                needs: vec![FOR_TESTS - 1],
            }
            .encode(),
        )
        .await
        .unwrap();
    for from in [&alice, &dave] {
        for to in [&alice, &bob, &carol, &dave] {
            if !std::ptr::eq(from, to) {
                carry(from, to, space).await;
            }
        }
    }
    for at in [&alice, &bob, &carol] {
        assert_eq!(missing(at, space, &alice).await, [FOR_TESTS]);
        assert_eq!(missing(at, space, &bob).await, [FOR_TESTS]);
        assert_eq!(missing(at, space, &dave).await, [FOR_TESTS]);
        assert_eq!(stated(at, space, &carol).await, None);
        assert_eq!(
            missing(at, space, &carol).await,
            [ADMINISTRATOR_SLOTS, FOR_TESTS],
            "a device that states nothing lacks all of it"
        );
    }
    let soon = bob.engine().update_state(&space).await.unwrap();
    assert_eq!(soon.need, crate::UpdateNeed::Soon);
    assert_eq!(soon.missing, [FOR_TESTS]);
    assert_eq!(soon.asked_by, [alice.id()]);

    // Bob's build gains the feature: his state clears at once, and his
    // statement goes with his next unit, which confirms him at the others.
    bob.engine().lock().await.later.implement(FOR_TESTS);
    assert_eq!(
        bob.engine().update_state(&space).await.unwrap(),
        UpdateState::default()
    );
    assert_eq!(missing(&alice, space, &bob).await, [FOR_TESTS], "not yet");
    edit(&bob, space, &doc, "b").await;
    carry(&bob, &alice, space).await;
    assert_eq!(missing(&alice, space, &bob).await, Vec::<Feature>::new());
    assert_eq!(missing(&alice, space, &carol).await.len(), 2);
    let not_ready = listed(&alice, space)
        .await
        .into_iter()
        .filter(|listed| !listed.missing.is_empty())
        .count();
    assert_eq!(not_ready, 3, "Alice, Carol and Dave have not confirmed");

    // Alice withdraws her needs: nothing is missing of anyone.
    alice
        .engine()
        .write_system(
            space,
            types::FEATURES,
            FeatureStatement {
                has: Some(features),
                needs: Vec::new(),
            }
            .encode(),
        )
        .await
        .unwrap();
    assert!(
        listed(&alice, space)
            .await
            .iter()
            .all(|listed| listed.missing.is_empty())
    );
}
