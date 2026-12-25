//! A unit a stub of a newcomer's base names is checked against the stub
//! when it arrives, whether or not the newcomer asked for it (units.md, 3.9
//! "A base", "Where it stops" and "Provisional"): a unit that matches shows
//! the stub true, and one whose author, `seq` or cuts differ from the
//! stub's has the stub reported as `BadStub` against the snapshot's sender.
//! Either way the unit is not placed and the base stands, before a restart
//! and after it. A device that started with history holds no base, and
//! places the unit.

use crate::advanced::{AdapterRegistry, Clock, Engine, ManualClock, Platform};
use crate::checkpoints::CheckpointPolicy;
use frasil_events::EventId;
use frasil_space::{HistoryMode, Level, Via};
use frasil_units::stream::Opening;
use std::sync::Arc;

fn clock() -> Arc<ManualClock> {
    Arc::new(ManualClock::new(1_000, Some(1_800_000_000)))
}

/// A device of its own store, which it opens again with [`Kept::reopen`].
struct Kept {
    platform: Platform,
    sealed: Vec<u8>,
    key: u8,
    device: Engine,
}

impl Kept {
    async fn new(key: u8, clock: &Arc<ManualClock>) -> Self {
        let platform = Platform::memory().with_clock(clock.clone() as Arc<dyn Clock>);
        let (device, sealed) = Engine::create(
            platform.clone(),
            &[key; 32],
            AdapterRegistry::with_builtins(),
        )
        .await
        .expect("a device");
        device.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
        Self {
            platform,
            sealed: sealed.to_vec(),
            key,
            device,
        }
    }

    /// The device stops, and opens again from its store.
    async fn reopen(self) -> Self {
        let Self {
            platform,
            sealed,
            key,
            device,
        } = self;
        device.keep_reading().await.unwrap();
        drop(device);
        let device = Engine::open(
            platform.clone(),
            &sealed,
            &[key; 32],
            AdapterRegistry::with_builtins(),
        )
        .await
        .expect("the device opens again");
        device.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
        Self {
            platform,
            sealed,
            key,
            device,
        }
    }
}

async fn grant(by: &Engine, to: &Engine, space: EventId, history: HistoryMode) -> EventId {
    by.grant_device(
        space,
        to.public_keys().clone(),
        Level::Write,
        history,
        Via::Code,
    )
    .await
    .expect("a grant")
}

async fn write(device: &Engine, space: EventId, doc: &Opening, words: &str) -> EventId {
    device
        .edit_document(space, doc, |d| {
            let body = d.get_text("body");
            body.insert(body.len_unicode(), words).unwrap();
        })
        .await
        .expect("an edit")
}

/// Every event `from` holds of `space`, handed to `to`, the units behind
/// `to`'s base among them, which `to` did not ask for.
async fn carry_all(from: &Engine, to: &Engine, space: EventId) {
    to.follow(space).await;
    to.ingest(space, from.events(&space).await).await.unwrap();
}

/// What `from` holds of `space`, handed to `to`, but the units `to` holds
/// only as stubs of its base, as a sync session sends nothing from before
/// a newcomer's base unasked.
async fn carry_after_base(from: &Engine, to: &Engine, space: EventId) {
    to.follow(space).await;
    let mut signed = Vec::new();
    for event in from.events(&space).await {
        let id = frasil_events::decode(&event).unwrap().id();
        if !to
            .read(&space, |r| r.base_stubs(&id))
            .await
            .unwrap_or(false)
        {
            signed.push(event);
        }
    }
    to.ingest(space, signed).await.unwrap();
}

/// How `device` holds `id` in `space`: whether as a stub of its base and
/// not in full, whether it reported the stub as contradicted, whether the
/// unit showed the stub true, and whether it asks for the unit.
async fn held(device: &Engine, space: EventId, id: EventId) -> (bool, bool, bool, bool) {
    device
        .read(&space, |r| {
            let log = r.log().expect("the log");
            (
                r.base_stubs(&id) && log.is_stub_confirmed(id) && !log.contains(id),
                r.contradicted_base().contains(&id),
                r.base_stubs(&id) && !r.unshown_base_stubs().contains(&id),
                r.asks_for(&id),
            )
        })
        .await
        .unwrap()
}

/// The device's level in `space`, and what it reads of `doc`.
async fn standing(device: &Engine, space: EventId, doc: &Opening) -> (Option<Level>, String) {
    let level = device
        .read(&space, |r| r.level_of(&device.device_id()))
        .await
        .unwrap();
    let text = device
        .document(&space, &doc.stream())
        .await
        .map(|d| d.get_text("body").to_string())
        .unwrap_or_default();
    (level, text)
}

/// What a lying sender changes in a stub.
type Lie = fn(&mut frasil_units::Stub);

/// Alice writes a unit and admits Frank with history, whose grant names
/// it; she admits Dana from now on and writes again. Alice's snapshot for
/// Dana, with `lie` told of the unit's stub, is signed by Alice. Dana takes
/// what Alice holds after her base: she holds the unit as a stub of her
/// base, does not ask for it, and has not seen it.
struct Scene {
    clock: Arc<ManualClock>,
    alice: Engine,
    dana: Kept,
    space: EventId,
    note: Opening,
    one: EventId,
}

impl Scene {
    async fn new(lie: Option<Lie>) -> Self {
        let clock = clock();
        let alice = Kept::new(1, &clock).await.device;
        let frank = Kept::new(6, &clock).await.device;
        let dana = Kept::new(9, &clock).await;
        let space = alice.create_space().await.unwrap();
        let note = alice.new_document().unwrap();
        let one = write(&alice, space, &note, "one").await;
        grant(&alice, &frank, space, HistoryMode::WithHistory).await;
        carry_all(&alice, &frank, space).await;
        let admitting = grant(&alice, &dana.device, space, HistoryMode::FromNowOn).await;
        let made = alice
            .newcomer_snapshot(&space, admitting)
            .await
            .expect("a snapshot");
        let signed = match lie {
            None => made.signed.clone(),
            Some(lie) => {
                let mut snapshot =
                    frasil_units::snapshot::SpaceSnapshot::read(&made.signed, &space, &())
                        .expect("a snapshot")
                        .into_unverified();
                let stub = snapshot
                    .stubs
                    .iter_mut()
                    .find(|stub| stub.id == one)
                    .expect("a stub of the unit");
                lie(stub);
                snapshot.sign(alice.signer()).expect("signed")
            }
        };
        dana.device.follow(space).await;
        dana.device
            .adopt_snapshot(space, &signed, made.parts())
            .await
            .expect("the snapshot is taken");
        write(&alice, space, &note, " two").await;
        carry_after_base(&alice, &dana.device, space).await;
        assert_eq!(
            held(&dana.device, space, one).await,
            (true, false, false, false),
            "Dana holds the unit as a stub of her base, unseen and unasked"
        );
        assert_eq!(
            standing(&dana.device, space, &note).await,
            (Some(Level::Write), "one two".to_owned())
        );
        Self {
            clock,
            alice,
            dana,
            space,
            note,
            one,
        }
    }
}

/// The unit behind Dana's honest stub reaches her unasked, with the rest
/// of what Alice holds: it shows the stub true, is not placed, and Dana
/// stands as before. Opened again, she has not seen it, until it reaches
/// her again.
#[tokio::test]
async fn a_unit_that_arrives_unasked_shows_its_base_stub_true() {
    let mut scene = Scene::new(None).await;
    let (space, one) = (scene.space, scene.one);
    for _ in 0..2 {
        carry_all(&scene.alice, &scene.dana.device, space).await;
        assert_eq!(
            held(&scene.dana.device, space, one).await,
            (true, false, true, false)
        );
        assert_eq!(
            standing(&scene.dana.device, space, &scene.note).await,
            (Some(Level::Write), "one two".to_owned())
        );
        scene.dana = scene.dana.reopen().await;
        assert_eq!(
            held(&scene.dana.device, space, one).await,
            (true, false, false, false)
        );
    }
}

/// The unit behind a stub of Dana's base whose author, `seq` or cuts
/// `lie` changed reaches her unasked, handed to intake: the stub is
/// reported against Alice, the unit is neither placed nor refused, and
/// Dana keeps her base and stands as before. Whether the stub was
/// contradicted is not kept at rest: opened again, Dana reports it once
/// the unit reaches her again.
async fn a_belied_stub_is_reported_on_arrival(lie: Lie) {
    let mut scene = Scene::new(Some(lie)).await;
    let (space, one) = (scene.space, scene.one);
    let unit = scene
        .alice
        .read(&space, |r| r.log().unwrap().event(one).unwrap().signed())
        .await
        .unwrap();
    for _ in 0..2 {
        let got = scene
            .dana
            .device
            .ingest(space, vec![unit.clone()])
            .await
            .unwrap();
        assert!(got.placed.is_empty() && got.refused.is_empty());
        assert_eq!(
            held(&scene.dana.device, space, one).await,
            (true, true, false, false)
        );
        assert_eq!(
            standing(&scene.dana.device, space, &scene.note).await,
            (Some(Level::Write), "one two".to_owned())
        );
        scene.dana = scene.dana.reopen().await;
        assert_eq!(
            held(&scene.dana.device, space, one).await,
            (true, false, false, false)
        );
    }
    // With everything else Alice holds, as a session that sends it all.
    carry_all(&scene.alice, &scene.dana.device, space).await;
    assert_eq!(
        held(&scene.dana.device, space, one).await,
        (true, true, false, false)
    );
}

#[tokio::test]
async fn a_base_stub_with_a_false_author_is_reported_when_its_unit_arrives() {
    a_belied_stub_is_reported_on_arrival(|stub| {
        stub.author = frasil_crypto::device::DeviceId([3; 32]);
    })
    .await;
}

#[tokio::test]
async fn a_base_stub_with_a_false_seq_is_reported_when_its_unit_arrives() {
    a_belied_stub_is_reported_on_arrival(|stub| stub.seq += 10).await;
}

#[tokio::test]
async fn a_base_stub_with_false_cuts_is_reported_when_its_unit_arrives() {
    a_belied_stub_is_reported_on_arrival(|stub| {
        stub.cuts = frasil_events::Cuts::new(&[EventId([9; 32])]).unwrap();
    })
    .await;
}

/// Dana restarts before the unit behind her false stub first reaches her:
/// her base holds the stub as she stored it, and the unit, arriving
/// unasked, has it reported against Alice.
#[tokio::test]
async fn a_belied_base_stub_is_reported_when_its_unit_arrives_after_a_restart() {
    let mut scene = Scene::new(Some(|stub| stub.seq += 10)).await;
    let (space, one) = (scene.space, scene.one);
    scene.dana = scene.dana.reopen().await;
    assert_eq!(
        held(&scene.dana.device, space, one).await,
        (true, false, false, false)
    );
    carry_all(&scene.alice, &scene.dana.device, space).await;
    assert_eq!(
        held(&scene.dana.device, space, one).await,
        (true, true, false, false)
    );
    assert_eq!(
        standing(&scene.dana.device, space, &scene.note).await,
        (Some(Level::Write), "one two".to_owned())
    );
}

/// The same events reach Dana, who started from a false stub, and Gwen,
/// whom Alice admits with history: Gwen holds no base, places the unit and
/// reports nothing; Dana reports the stub, and places nothing of it.
#[tokio::test]
async fn a_device_that_started_with_history_places_the_unit() {
    let scene = Scene::new(Some(|stub| {
        stub.author = frasil_crypto::device::DeviceId([3; 32]);
    }))
    .await;
    let (space, one) = (scene.space, scene.one);
    let gwen = Kept::new(7, &scene.clock).await.device;
    grant(&scene.alice, &gwen, space, HistoryMode::WithHistory).await;
    for device in [&gwen, &scene.dana.device] {
        carry_all(&scene.alice, device, space).await;
    }
    let at_gwen = gwen
        .read(&space, |r| {
            (
                r.has_base(),
                r.contradicted_base().is_empty(),
                r.log().unwrap().contains(one),
            )
        })
        .await
        .unwrap();
    assert_eq!(at_gwen, (false, true, true));
    assert_eq!(
        standing(&gwen, space, &scene.note).await,
        (Some(Level::Write), "one two".to_owned())
    );
    assert_eq!(
        held(&scene.dana.device, space, one).await,
        (true, true, false, false)
    );
}
