//! A newcomer that starts from a checkpoint keeps, of the envelopes its
//! space snapshot hands it (units.md, 2.11 The space snapshot, key 14),
//! those the checkpoint's cuts reach: the envelopes a replica that forgot
//! under that checkpoint keeps (roster.md, 3.15.6, "Starting from a
//! checkpoint"). It cannot open them, and counts each it keeps as the
//! checkpoint it is; one the checkpoint does not reach it does not keep,
//! so it judges every event after the checkpoint as a replica that holds
//! everything does, before its device is opened again and after.

use super::{Scene, WITH_HISTORY};
use crate::advanced::{AdapterRegistry, Engine, Platform};
use frasil_base::cbor;
use frasil_crypto::schemes::{Scheme, Signer};
use frasil_events::{Envelope, Event, EventId, kind};
use frasil_space::{HistoryMode, Level, Via};
use frasil_units::snapshot::SpaceSnapshot;
use std::collections::BTreeSet;

/// A device with its store and sealed keys, to open it again: Dave, admitted
/// "from now on", unless a test says otherwise.
struct Device {
    engine: Engine,
    platform: Platform,
    sealed: Vec<u8>,
    key: u8,
}

impl Device {
    async fn new() -> Self {
        Self::with_key(4).await
    }

    async fn with_key(key: u8) -> Self {
        // The clock the scene's devices read.
        let clock = std::sync::Arc::new(crate::advanced::ManualClock::new(
            1_000,
            Some(1_800_000_000),
        ));
        let platform = Platform::memory().with_clock(clock);
        let (engine, sealed) = Engine::create(
            platform.clone(),
            &[key; 32],
            AdapterRegistry::with_builtins(),
        )
        .await
        .unwrap();
        engine.set_checkpoint_policy(crate::CheckpointPolicy::MANUAL.forgetting(false));
        Self {
            engine,
            platform,
            sealed: sealed.to_vec(),
            key,
        }
    }

    async fn reopen(&mut self) {
        let engine = Engine::open(
            self.platform.clone(),
            &self.sealed,
            &[self.key; 32],
            AdapterRegistry::with_builtins(),
        )
        .await
        .unwrap();
        engine.set_checkpoint_policy(crate::CheckpointPolicy::MANUAL.forgetting(false));
        self.engine = engine;
    }

    /// The checkpoint envelopes the device keeps.
    async fn kept(&self, space: EventId) -> BTreeSet<EventId> {
        self.engine
            .read(&space, |replica| {
                replica.log().map_or_else(BTreeSet::new, |log| {
                    log.kept_envelopes().map(Event::id).collect()
                })
            })
            .await
            .unwrap()
    }
}

/// The checkpoint in effect at `device`.
async fn in_effect(device: &Engine, space: EventId) -> Option<EventId> {
    device
        .checkpoint_status(&space)
        .await
        .unwrap()
        .in_effect
        .map(|id| EventId(*id.as_bytes()))
}

/// Alice's first event after checkpoint `c`: her vote for it.
async fn first_after(alice: &Engine, space: EventId, c: EventId) -> Event {
    let author = alice.device_id();
    alice
        .read(&space, move |replica| {
            let log = replica.log().unwrap();
            log.canonical()
                .into_iter()
                .filter_map(|id| log.event(id))
                .filter(|event| *event.author() == author && event.cuts().contains(&c))
                .min_by_key(|event| event.seq())
                .cloned()
        })
        .await
        .unwrap()
        .expect("Alice signed after the checkpoint")
}

/// The last space event `alice` signed: the grant she signed last, in
/// the tests that call it.
async fn last_space_event(alice: &Engine, space: EventId) -> Event {
    let author = alice.device_id();
    alice
        .read(&space, move |replica| {
            let log = replica.log().unwrap();
            log.canonical()
                .into_iter()
                .rev()
                .filter_map(|id| log.event(id))
                .find(|e| *e.author() == author && e.kind() == kind::SPACE && !e.is_genesis())
                .cloned()
        })
        .await
        .unwrap()
        .expect("Alice's grant")
}

/// The signed snapshot `signed` with `envelope` added to its key 14,
/// signed again by its sender, `by`.
fn with_handed(signed: &[u8], by: &Engine, envelope: &Event) -> Vec<u8> {
    let outer = cbor::decode(signed).unwrap();
    let [snapshot, _] = outer.as_array().unwrap() else {
        unreachable!("a signed snapshot");
    };
    let mut snapshot = SpaceSnapshot::decode(snapshot.as_bytes().unwrap()).unwrap();
    let section = snapshot.checkpoint.as_mut().expect("key 12");
    section.cut_chain.push(envelope.signed());
    section
        .cut_chain
        .sort_by_key(|signed| frasil_events::decode(signed).unwrap().id());
    snapshot.sign(by.signer()).unwrap()
}

/// What a peer that truncated under `c` serves Dave from what Alice
/// holds (peers.md, "Truncation"): every event but those of `c`'s past,
/// of which it keeps the genesis, `c`'s skeleton cut and the roots and
/// enrolments that cut names. It answers `Missing` for the rest.
async fn serve(alice: &Engine, dave: &Engine, space: EventId, c: EventId) {
    let truncated = truncated_under(alice, space, c).await;
    serve_but(alice, dave, space, &truncated).await;
}

/// What a peer that truncated under `c` no longer holds.
async fn truncated_under(alice: &Engine, space: EventId, c: EventId) -> BTreeSet<EventId> {
    alice
        .read(&space, move |replica| {
            let log = replica.log().unwrap();
            let checkpoint = log.event(c).unwrap();
            let mut kept = BTreeSet::from([space]);
            if let Some(twin) = frasil_units::snapshot::twin_of(checkpoint) {
                kept.insert(twin);
                let cut = log.event(twin).unwrap();
                kept.extend(frasil_units::snapshot::cut_enrolments(cut).unwrap_or_default());
            }
            log.canonical()
                .into_iter()
                .filter(|id| !kept.contains(id) && log.precedes(*id, c))
                .collect()
        })
        .await
        .unwrap()
}

/// Every event Alice holds but `truncated`, for which Dave is answered
/// `Missing`, and the objects he lacks.
async fn serve_but(alice: &Engine, dave: &Engine, space: EventId, truncated: &BTreeSet<EventId>) {
    let served: Vec<Vec<u8>> = alice
        .events(&space)
        .await
        .into_iter()
        .filter(|signed| frasil_events::decode(signed).is_ok_and(|e| !truncated.contains(&e.id())))
        .collect();
    dave.ingest(space, served).await.unwrap();
    for _ in 0..8 {
        let wanted = dave.read(&space, |replica| replica.wanted()).await.unwrap();
        if wanted.is_empty() {
            break;
        }
        dave.take_truncated(space, &wanted).await.unwrap();
    }
    for locator in dave.missing_objects(&space).await {
        if let Some(object) = alice.stored_object(&space, &locator).await {
            let _ = dave.receive_object(space, &locator, &object).await;
        }
    }
}

/// Whether `device` judges `id` valid, and the class it gives otherwise.
async fn verdict(device: &Engine, space: EventId, id: EventId) -> Result<(), String> {
    device
        .read(&space, move |replica| match replica.status(&id) {
            Some(status) if status.is_valid() => Ok(()),
            Some(status) => Err(format!("{:?}", status.class())),
            None => Err("no verdict".to_owned()),
        })
        .await
        .unwrap()
}

/// Carol administers and her checkpoint is the first: Alice's vote for it
/// has as `prev` the grant that admitted Carol, a space event that is no
/// checkpoint. Then Alice admits Dave "from now on".
async fn a_vote_whose_prev_is_no_checkpoint() -> (Scene, EventId, Event, Event) {
    let mut scene = Scene::new(WITH_HISTORY, true).await;
    scene.carol_checkpoints().await;
    let space = scene.space;
    let c = in_effect(&scene.alice, space).await.expect("in effect");
    let vote = first_after(&scene.alice, space, c).await;
    let prev = vote.prev().expect("Alice signed before");
    let grant = scene
        .alice
        .read(&space, move |replica| {
            replica.log().unwrap().event(prev).cloned()
        })
        .await
        .unwrap()
        .expect("Alice holds it");
    assert_eq!(grant.kind(), kind::SPACE, "a space event");
    assert!(grant.cuts().is_empty(), "before the first checkpoint");
    assert_eq!(verdict(&scene.alice, space, vote.id()).await, Ok(()));
    assert_eq!(verdict(&scene.carol, space, vote.id()).await, Ok(()));
    (scene, c, vote, grant)
}

/// Dave's snapshot from Alice, with `extra` handed under key 14 too.
async fn admit(scene: &Scene, dave: &Device, extra: Option<&Event>) -> Vec<EventId> {
    let space = scene.space;
    let admitting = scene
        .alice
        .grant_device(
            space,
            dave.engine.public_keys().clone(),
            Level::Write,
            HistoryMode::FromNowOn,
            Via::Code,
        )
        .await
        .unwrap();
    let snapshot = scene
        .alice
        .newcomer_snapshot(&space, admitting)
        .await
        .unwrap();
    let signed = match extra {
        Some(envelope) => with_handed(&snapshot.signed, &scene.alice, envelope),
        None => snapshot.signed.clone(),
    };
    let handed = {
        let outer = cbor::decode(&signed).unwrap();
        let [map, _] = outer.as_array().unwrap() else {
            unreachable!("a signed snapshot");
        };
        let read = SpaceSnapshot::decode(map.as_bytes().unwrap()).unwrap();
        read.checkpoint
            .expect("key 12")
            .cut_chain
            .iter()
            .map(|signed| frasil_events::decode(signed).unwrap().id())
            .collect()
    };
    dave.engine.follow(space).await;
    dave.engine
        .adopt_snapshot(space, &signed, snapshot.parts())
        .await
        .unwrap();
    handed
}

/// Dave is handed, beside the chain, the envelope of the grant Alice's
/// vote follows. His checkpoint's cuts reach nothing, so he keeps none,
/// and judges the vote valid as Alice and Carol do, and as he does when
/// not handed it: with his device opened again before he holds the
/// checkpoint, or after.
#[tokio::test]
async fn a_newcomer_keeps_no_handed_envelope_its_checkpoint_does_not_reach() {
    for (handed, reopens) in [
        (false, None),
        (true, None),
        (true, Some(false)),
        (true, Some(true)),
    ] {
        let (scene, c, vote, grant) = a_vote_whose_prev_is_no_checkpoint().await;
        let space = scene.space;
        let mut dave = Device::new().await;
        let chain = admit(&scene, &dave, handed.then_some(&grant)).await;
        let expected: Vec<EventId> = handed.then_some(grant.id()).into_iter().collect();
        assert_eq!(chain, expected);
        let case = format!("handed {handed}, opened again {reopens:?}");
        if reopens == Some(false) {
            dave.reopen().await;
        }
        serve(&scene.alice, &dave.engine, space, c).await;
        assert_eq!(dave.kept(space).await, BTreeSet::new(), "{case}");
        assert_eq!(
            verdict(&dave.engine, space, vote.id()).await,
            Ok(()),
            "{case}"
        );
        assert_eq!(in_effect(&dave.engine, space).await, Some(c), "{case}");
        if reopens == Some(true) {
            dave.reopen().await;
            assert_eq!(dave.kept(space).await, BTreeSet::new(), "{case}");
            assert_eq!(
                verdict(&dave.engine, space, vote.id()).await,
                Ok(()),
                "{case}"
            );
            assert_eq!(in_effect(&dave.engine, space).await, Some(c), "{case}");
        }
    }
}

/// A newcomer handed the envelope of a grant beside its checkpoint's chain
/// later forgets under the next checkpoint, and its device is opened
/// again: it keeps the envelope of the checkpoint it started from, which
/// the next one's cuts reach, and not the grant's, which its store still
/// holds from the snapshot.
#[tokio::test]
async fn a_newcomer_that_forgot_keeps_no_handed_envelope_once_opened_again() {
    let alice = Device::with_key(1).await.engine;
    let erin = Device::with_key(6).await.engine;
    let space = alice.create_space().await.unwrap();
    let doc = alice.new_document().unwrap();
    super::write(&alice, space, &doc, "0").await.unwrap();
    alice
        .grant_device(
            space,
            erin.public_keys().clone(),
            Level::Read,
            WITH_HISTORY,
            Via::Code,
        )
        .await
        .unwrap();
    let grant = last_space_event(&alice, space).await;
    alice.propose_checkpoint(space).await.unwrap();
    let c = in_effect(&alice, space).await.expect("in effect");
    let mut dave = Device::new().await;
    let admitting = alice
        .grant_device(
            space,
            dave.engine.public_keys().clone(),
            Level::Write,
            HistoryMode::FromNowOn,
            Via::Code,
        )
        .await
        .unwrap();
    let snapshot = alice.newcomer_snapshot(&space, admitting).await.unwrap();
    dave.engine.follow(space).await;
    dave.engine
        .adopt_snapshot(
            space,
            &with_handed(&snapshot.signed, &alice, &grant),
            snapshot.parts(),
        )
        .await
        .unwrap();
    // A peer that lost the grant.
    let lost = BTreeSet::from([grant.id()]);
    serve_but(&alice, &dave.engine, space, &lost).await;
    assert_eq!(in_effect(&dave.engine, space).await, Some(c));
    assert_eq!(dave.kept(space).await, BTreeSet::new());
    alice.acknowledge_checkpoint(space).await.unwrap();
    alice.propose_checkpoint(space).await.unwrap();
    super::write(&alice, space, &doc, " 1").await.unwrap();
    let next = in_effect(&alice, space).await.expect("in effect");
    assert_ne!(next, c);
    serve_but(&alice, &dave.engine, space, &lost).await;
    assert_eq!(in_effect(&dave.engine, space).await, Some(next));
    super::durable(&dave.engine, space).await;
    assert!(dave.engine.forget_before_checkpoint(space).await.unwrap() > 0);
    assert_eq!(dave.kept(space).await, BTreeSet::from([c]));
    dave.reopen().await;
    assert_eq!(dave.kept(space).await, BTreeSet::from([c]));
    assert_eq!(in_effect(&dave.engine, space).await, Some(next));
}

/// An honest sender that forgot under its last checkpoint hands the
/// envelopes of the checkpoints its cuts reach: the newcomer keeps every
/// one of them, before its device is opened again and after, and judges
/// what follows as the sender does. Handed beside them the envelope of a
/// space event that is no checkpoint, it keeps the same.
#[tokio::test]
async fn a_newcomer_keeps_every_envelope_an_honest_sender_hands() {
    for stray in [false, true] {
        let mut scene = Scene::new(WITH_HISTORY, true).await;
        scene.run("k").await;
        let space = scene.space;
        let first = in_effect(&scene.alice, space).await.expect("in effect");
        // The grant that admitted Carol, which Alice's checkpoint follows.
        let grant = scene
            .alice
            .read(&space, move |replica| {
                let log = replica.log().unwrap();
                let prev = log.event(first)?.prev()?;
                log.event(prev).cloned()
            })
            .await
            .unwrap()
            .expect("Alice's grant");
        assert_eq!(grant.kind(), kind::SPACE);
        assert!(!grant.is_genesis());
        scene.carol_checkpoints().await;
        scene.run("a").await;
        let c = in_effect(&scene.alice, space).await.expect("in effect");
        let vote = first_after(&scene.alice, space, c).await;
        let mut dave = Device::new().await;
        let chain = admit(&scene, &dave, stray.then_some(&grant)).await;
        let mut honest: BTreeSet<EventId> = chain.into_iter().collect();
        if stray {
            assert!(honest.remove(&grant.id()));
        }
        assert_eq!(honest, BTreeSet::from([first]), "the first checkpoint");
        serve(&scene.alice, &dave.engine, space, c).await;
        assert_eq!(dave.kept(space).await, honest, "stray {stray}");
        assert_eq!(verdict(&dave.engine, space, vote.id()).await, Ok(()));
        assert_eq!(in_effect(&dave.engine, space).await, Some(c));
        dave.reopen().await;
        assert_eq!(dave.kept(space).await, honest, "stray {stray}");
        assert_eq!(verdict(&dave.engine, space, vote.id()).await, Ok(()));
        assert_eq!(in_effect(&dave.engine, space).await, Some(c));
    }
}

/// A snapshot taken while no checkpoint is in effect names none and hands
/// no envelope; one that hands envelopes without naming a checkpoint is
/// malformed (units.md, 2.11 The space snapshot). The newcomer keeps none.
#[tokio::test]
async fn a_newcomer_whose_snapshot_names_no_checkpoint_keeps_no_envelope() {
    let scene = Scene::new(WITH_HISTORY, true).await;
    let space = scene.space;
    let grant = last_space_event(&scene.alice, space).await;
    let dave = Device::new().await;
    let admitting = scene
        .alice
        .grant_device(
            space,
            dave.engine.public_keys().clone(),
            Level::Write,
            HistoryMode::FromNowOn,
            Via::Code,
        )
        .await
        .unwrap();
    let snapshot = scene
        .alice
        .newcomer_snapshot(&space, admitting)
        .await
        .unwrap();
    let outer = cbor::decode(&snapshot.signed).unwrap();
    let [map, _] = outer.as_array().unwrap() else {
        unreachable!("a signed snapshot");
    };
    let map = map.as_bytes().unwrap();
    assert_eq!(SpaceSnapshot::decode(map).unwrap().checkpoint, None);
    let mut entries = cbor::decode(map).unwrap().as_map().unwrap().clone();
    entries.insert(
        14,
        cbor::Value::Array(vec![cbor::Value::from(grant.signed().as_slice())]),
    );
    let without_key_12 = frasil_units::snapshot::sign_snapshot(
        scene.alice.signer(),
        &cbor::Value::Map(entries).encode(),
    );
    dave.engine.follow(space).await;
    assert!(
        dave.engine
            .adopt_snapshot(space, &without_key_12, snapshot.parts())
            .await
            .is_err()
    );
    dave.engine
        .adopt_snapshot(space, &snapshot.signed, snapshot.parts())
        .await
        .unwrap();
    dave.engine
        .ingest(space, scene.alice.events(&space).await)
        .await
        .unwrap();
    assert_eq!(dave.kept(space).await, BTreeSet::new());
}

/// A newcomer that started from one checkpoint and then starts from
/// another keeps the envelopes the second one's cuts reach, and no other:
/// those it kept by the first it holds aside again. Here the first
/// snapshot names an event that is no checkpoint, whose cuts name a
/// space event, and the second is the one Alice made, whose checkpoint's
/// cuts reach nothing. Dave then keeps no envelope and judges Alice's
/// vote valid, as Alice and Carol do, whether or not he held it before
/// the second snapshot, and with his device opened again.
#[tokio::test]
async fn a_newcomer_that_starts_from_another_checkpoint_keeps_what_it_reaches() {
    for judged_before in [false, true] {
        let (scene, c, vote, grant) = a_vote_whose_prev_is_no_checkpoint().await;
        let space = scene.space;
        let mut dave = Device::new().await;
        let admitting = scene
            .alice
            .grant_device(
                space,
                dave.engine.public_keys().clone(),
                Level::Write,
                HistoryMode::FromNowOn,
                Via::Code,
            )
            .await
            .unwrap();
        let snapshot = scene
            .alice
            .newcomer_snapshot(&space, admitting)
            .await
            .unwrap();
        // An event of the space that is no checkpoint and declares a cut.
        let signer = Signer::from_seeds(&[0x51; 32], &[0x52; 32], None);
        let named = Envelope {
            kind: kind::SPACE,
            log: Some(space),
            ed: *signer.identity_key(),
            kc: *signer.kc(),
            seq: 1,
            prev: None,
            parents: vec![space],
            cuts: vec![grant.id()],
            body: b"no checkpoint".to_vec(),
            scheme: Scheme::Hybrid,
        }
        .sign(&signer);
        let first = {
            let outer = cbor::decode(&snapshot.signed).unwrap();
            let [map, _] = outer.as_array().unwrap() else {
                unreachable!("a signed snapshot");
            };
            let mut first = SpaceSnapshot::decode(map.as_bytes().unwrap()).unwrap();
            let section = first.checkpoint.as_mut().expect("key 12");
            section.checkpoint = frasil_events::decode(&named).unwrap().id();
            section.cut_chain = vec![grant.signed()];
            first.sign(scene.alice.signer()).unwrap()
        };
        dave.engine.follow(space).await;
        dave.engine
            .adopt_snapshot(space, &first, snapshot.parts())
            .await
            .unwrap();
        let mut events: Vec<Vec<u8>> = scene
            .alice
            .events(&space)
            .await
            .into_iter()
            .filter(|signed| frasil_events::decode(signed).is_ok_and(|e| e.is_genesis()))
            .collect();
        events.push(named);
        dave.engine.ingest(space, events).await.unwrap();
        let case = format!("judged before {judged_before}");
        assert_eq!(
            dave.kept(space).await,
            BTreeSet::from([grant.id()]),
            "{case}"
        );
        if judged_before {
            serve(&scene.alice, &dave.engine, space, c).await;
        }
        dave.engine
            .adopt_snapshot(space, &snapshot.signed, snapshot.parts())
            .await
            .unwrap();
        serve(&scene.alice, &dave.engine, space, c).await;
        assert_eq!(dave.kept(space).await, BTreeSet::new(), "{case}");
        assert_eq!(
            verdict(&dave.engine, space, vote.id()).await,
            Ok(()),
            "{case}"
        );
        assert_eq!(in_effect(&dave.engine, space).await, Some(c), "{case}");
        dave.reopen().await;
        assert_eq!(dave.kept(space).await, BTreeSet::new(), "{case}");
        assert_eq!(
            verdict(&dave.engine, space, vote.id()).await,
            Ok(()),
            "{case}"
        );
        assert_eq!(in_effect(&dave.engine, space).await, Some(c), "{case}");
    }
}

/// Whether `device`'s store holds an `event` record in state 6 of `id`.
async fn kept_alone_at_rest(device: &Engine, space: EventId, id: EventId) -> bool {
    let state = device.lock().await;
    matches!(
        state
            .vault
            .get(&space.0, frasil_store::Table::Event, &id.0)
            .await
            .unwrap(),
        Some(frasil_store::TableValue::Event(record))
            if record.state == frasil_store::tables::EventState::KeptAlone
    )
}

/// A newcomer holds aside, and its store keeps in state 6, a handed
/// envelope nothing it holds declares, before and after it opens again.
/// When it forgets under a later checkpoint, the commit that forgets
/// deletes that record, and keeps the one of the envelope it keeps; opened
/// again, it keeps what its store holds (at-rest.md, "Forgetting before a
/// checkpoint").
#[tokio::test]
async fn forgetting_deletes_the_record_of_an_envelope_it_lets_go() {
    let alice = Device::with_key(1).await.engine;
    let erin = Device::with_key(6).await.engine;
    let space = alice.create_space().await.unwrap();
    let doc = alice.new_document().unwrap();
    super::write(&alice, space, &doc, "0").await.unwrap();
    alice
        .grant_device(
            space,
            erin.public_keys().clone(),
            Level::Read,
            WITH_HISTORY,
            Via::Code,
        )
        .await
        .unwrap();
    let grant = last_space_event(&alice, space).await;
    alice.propose_checkpoint(space).await.unwrap();
    let c = in_effect(&alice, space).await.expect("in effect");
    let mut dave = Device::new().await;
    let admitting = alice
        .grant_device(
            space,
            dave.engine.public_keys().clone(),
            Level::Write,
            HistoryMode::FromNowOn,
            Via::Code,
        )
        .await
        .unwrap();
    let snapshot = alice.newcomer_snapshot(&space, admitting).await.unwrap();
    dave.engine.follow(space).await;
    dave.engine
        .adopt_snapshot(
            space,
            &with_handed(&snapshot.signed, &alice, &grant),
            snapshot.parts(),
        )
        .await
        .unwrap();
    let lost = BTreeSet::from([grant.id()]);
    serve_but(&alice, &dave.engine, space, &lost).await;
    let aside = dave
        .engine
        .read(&space, move |replica| replica.checkpoints_held_aside())
        .await
        .unwrap();
    assert!(dave.kept(space).await.is_empty());
    assert!(aside.contains(&grant.id()));
    assert!(kept_alone_at_rest(&dave.engine, space, grant.id()).await);
    dave.reopen().await;
    assert!(dave.kept(space).await.is_empty());
    assert!(kept_alone_at_rest(&dave.engine, space, grant.id()).await);
    serve_but(&alice, &dave.engine, space, &lost).await;
    alice.acknowledge_checkpoint(space).await.unwrap();
    alice.propose_checkpoint(space).await.unwrap();
    super::write(&alice, space, &doc, " 1").await.unwrap();
    let next = in_effect(&alice, space).await.expect("in effect");
    serve_but(&alice, &dave.engine, space, &lost).await;
    assert_eq!(in_effect(&dave.engine, space).await, Some(next));
    super::durable(&dave.engine, space).await;
    assert!(dave.engine.forget_before_checkpoint(space).await.unwrap() > 0);
    assert_eq!(dave.kept(space).await, BTreeSet::from([c]));
    assert!(!kept_alone_at_rest(&dave.engine, space, grant.id()).await);
    assert!(kept_alone_at_rest(&dave.engine, space, c).await);
    dave.reopen().await;
    assert_eq!(dave.kept(space).await, BTreeSet::from([c]));
    assert!(!kept_alone_at_rest(&dave.engine, space, grant.id()).await);
}
