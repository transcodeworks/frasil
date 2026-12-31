//! What a space needs of a later version than this build, now or soon
//! (units.md, 3.11 "Feature statements"): an administrator's statement
//! that names a feature this build lacks shows `Soon` and changes nothing
//! else; `Now` is exactly `needs_later_version`. Statements are written here
//! by hand, through the engine's system-unit writer, as a later version
//! would write them.

use crate::checkpoints::{CheckpointPolicy, LATER_RECORD_KEY};
use crate::{Device, Event, Events, Options, Storage, UpdateNeed, UpdateState};
use frasil_events::EventId;
use frasil_space::{HistoryMode, Level, MemberRef, Via};
use frasil_units::features::{FOR_TESTS, Feature, FeatureStatement};
use frasil_units::types;
use std::time::Duration;

/// A device that forgets what came before a checkpoint only when a test
/// asks it to: its upkeep, which runs beside the test, would otherwise
/// forget as soon as a checkpoint is in effect, and the events a test
/// then asks about would be gone.
async fn device(key: u8) -> Device {
    let device = Device::open_with(Storage::Memory, &[key; 32], Options::new().never_restored())
        .await
        .expect("a device");
    device
        .engine()
        .set_checkpoint_policy(CheckpointPolicy::AUTOMATIC.forgetting(false));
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

/// Grants `to` a level in `space`; an administrator at rank 10.
async fn grant(by: &Device, space: EventId, to: &Device, level: Level) -> EventId {
    by.engine()
        .grant_device_at(
            space,
            to.engine().public_keys().clone(),
            level,
            (level == Level::Administer).then_some(10),
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap()
}

/// Writes a statement unit of this content in `space`, as a device of a
/// later version would.
async fn write_statement(by: &Device, space: EventId, content: Vec<u8>) -> EventId {
    by.engine()
        .write_system(space, types::FEATURES, content)
        .await
        .unwrap()
}

/// Writes a statement that the space is going to need `needs`.
async fn needs(by: &Device, space: EventId, needs: &[Feature]) -> EventId {
    let mut needs = needs.to_vec();
    needs.sort_unstable();
    let statement = FeatureStatement {
        has: Some(Vec::new()),
        needs,
    };
    write_statement(by, space, statement.encode()).await
}

async fn state(device: &Device, space: EventId) -> UpdateState {
    let engine = device.engine().update_state(&space).await.unwrap();
    let public = device
        .space(crate::SpaceId::of(space))
        .await
        .unwrap()
        .update_state()
        .await
        .unwrap();
    assert_eq!(engine, public, "the engine and the space agree");
    let now = device.engine().needs_later_version(&space).await.unwrap();
    assert_eq!(
        public.need == UpdateNeed::Now,
        now,
        "now is needs_later_version"
    );
    public
}

fn soon(missing: &[Feature], asked_by: &[&Device]) -> UpdateState {
    let mut asked: Vec<crate::MemberId> = asked_by.iter().map(|d| d.id()).collect();
    asked.sort();
    UpdateState {
        need: UpdateNeed::Soon,
        missing: missing.to_vec(),
        asked_by: asked,
    }
}

/// Whether `id` is valid at `device`.
async fn valid(device: &Device, space: EventId, id: EventId) -> bool {
    device
        .engine()
        .read(&space, |r| r.status(&id).is_some_and(|s| s.is_valid()))
        .await
        .unwrap()
}

/// The reports of `space` that `events` gives until it has given nothing
/// for a second: changes of its update state and of needing a later
/// version now.
async fn reports(events: &mut Events, space: EventId) -> Vec<&'static str> {
    let mut out = Vec::new();
    let end = tokio::time::Instant::now() + Duration::from_secs(20);
    while tokio::time::Instant::now() < end {
        match tokio::time::timeout(Duration::from_secs(1), events.next()).await {
            Ok(Some(Event::UpdateStateChanged { space: at })) if at.event() == space => {
                out.push("changed");
            }
            Ok(Some(Event::NeedsLaterVersion { space: at })) if at.event() == space => {
                out.push("now");
            }
            Ok(Some(_)) => {}
            Ok(None) | Err(_) => break,
        }
    }
    out
}

/// Alice's space, with each of `others` granted its level and holding all
/// of it.
async fn shared(alice: &Device, others: &[(&Device, Level)]) -> EventId {
    let space = alice.engine().create_space().await.unwrap();
    for (other, level) in others {
        grant(alice, space, other, *level).await;
    }
    for (other, _) in others {
        carry(alice, other, space).await;
    }
    space
}

async fn edit(device: &Device, space: EventId, doc: &frasil_units::stream::Opening, text: &str) {
    device
        .engine()
        .edit_document(space, doc, |d| {
            let body = d.get_text("body");
            let _ = body.insert(body.len_unicode(), text);
        })
        .await
        .unwrap();
}

/// An administrator's need of a feature this build lacks shows `Soon` at
/// every member, reported once, and blocks nothing: the statement unit is
/// valid, a member under `Soon` writes and its unit is valid everywhere,
/// the administrator still administers, and no later version is needed
/// now. An unknown number is reported as missing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_administrators_need_shows_soon_and_blocks_nothing() {
    let alice = device(1).await;
    let bob = device(2).await;
    let carol = device(3).await;
    let space = shared(&alice, &[(&bob, Level::Write)]).await;
    let mut bobs = bob.events();
    assert_eq!(state(&bob, space).await, UpdateState::default());

    let statement = needs(&alice, space, &[FOR_TESTS]).await;
    carry(&alice, &bob, space).await;
    assert_eq!(state(&alice, space).await, soon(&[FOR_TESTS], &[&alice]));
    assert_eq!(state(&bob, space).await, soon(&[FOR_TESTS], &[&alice]));
    assert_eq!(reports(&mut bobs, space).await, ["changed"], "once");
    assert!(valid(&bob, space, statement).await);

    // Writing goes on, at the member and at the administrator.
    let doc = bob.engine().new_document().unwrap();
    edit(&bob, space, &doc, "under soon").await;
    carry(&bob, &alice, space).await;
    let text = alice
        .engine()
        .document(&space, &doc.stream())
        .await
        .unwrap()
        .get_text("body")
        .to_string();
    assert_eq!(text, "under soon");
    let granted = grant(&alice, space, &carol, Level::Write).await;
    let checkpoint = alice.engine().propose_checkpoint(space).await.unwrap();
    let me = bob.engine().device_id();
    let edited = bob
        .engine()
        .read(&space, |r| r.log().unwrap().chain_rev(&me).next())
        .await
        .unwrap()
        .unwrap();
    for device in [&alice, &bob, &carol] {
        carry(&alice, device, space).await;
        for id in [statement, edited, granted, checkpoint] {
            assert!(valid(device, space, id).await, "{id:?} stays valid");
        }
        assert!(!device.engine().needs_later_version(&space).await.unwrap());
    }
    assert_eq!(state(&carol, space).await, soon(&[FOR_TESTS], &[&alice]));
}

/// A statement never refuses, holds, delays or reorders anything: Bob holds
/// Dave's statement and Carol does not, and of the events both hold, each
/// judges every one valid, holds none pending, and orders them alike; then
/// each writes, and every write is valid at the administrator.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_statement_refuses_holds_delays_and_reorders_nothing() {
    let alice = device(4).await;
    let bob = device(5).await;
    let carol = device(6).await;
    let dave = device(26).await;
    let space = shared(
        &alice,
        &[
            (&bob, Level::Write),
            (&carol, Level::Write),
            (&dave, Level::Administer),
        ],
    )
    .await;
    let doc = alice.engine().new_document().unwrap();
    edit(&alice, space, &doc, "a").await;
    needs(&dave, space, &[FOR_TESTS, 1000]).await;
    edit(&alice, space, &doc, "b").await;
    carry(&alice, &bob, space).await;
    carry(&dave, &bob, space).await;
    carry(&alice, &carol, space).await;
    assert_eq!(state(&bob, space).await, soon(&[1000, FOR_TESTS], &[&dave]));
    assert_eq!(state(&carol, space).await, UpdateState::default());
    let judged = |device: &Device| {
        let engine = device.engine().clone();
        async move {
            engine
                .read(&space, |r| {
                    r.log()
                        .unwrap()
                        .canonical()
                        .into_iter()
                        .map(|id| (id, r.status(&id).map(|s| s.is_valid()), r.is_pending(&id)))
                        .collect::<Vec<_>>()
                })
                .await
                .unwrap()
        }
    };
    let (at_bob, at_carol) = (judged(&bob).await, judged(&carol).await);
    let shared_at_bob: Vec<_> = at_bob
        .iter()
        .filter(|(id, ..)| at_carol.iter().any(|(other, ..)| other == id))
        .cloned()
        .collect();
    assert_eq!(
        shared_at_bob, at_carol,
        "the same verdicts in the same order"
    );
    assert!(
        at_bob
            .iter()
            .all(|(_, valid, pending)| *valid == Some(true) && !pending)
    );
    for device in [&bob, &carol] {
        edit(device, space, &doc, "c").await;
        carry(device, &alice, space).await;
    }
    for (id, valid, _) in judged(&alice).await {
        assert_eq!(valid, Some(true), "{id:?}");
    }
    let text = alice
        .engine()
        .document(&space, &doc.stream())
        .await
        .unwrap()
        .get_text("body")
        .to_string();
    assert_eq!(text.len(), 4);
}

/// `Soon` clears when its administrator withdraws the need, is demoted or
/// removed, and at a build that has the feature; a demoted administrator
/// raised again counts again by its statement of before. Each change is
/// reported, back to none included.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn soon_clears_on_withdrawal_demotion_removal_and_a_build_that_has_it() {
    let alice = device(7).await;
    let bob = device(8).await;
    let carol = device(9).await;
    let dave = device(10).await;
    dave.engine().lock().await.later.implement(FOR_TESTS);
    let space = shared(
        &alice,
        &[
            (&bob, Level::Write),
            (&carol, Level::Administer),
            (&dave, Level::Write),
        ],
    )
    .await;
    let mut bobs = bob.events();
    let mut daves = dave.events();

    // Withdrawal.
    needs(&carol, space, &[FOR_TESTS]).await;
    carry(&carol, &alice, space).await;
    for other in [&bob, &dave] {
        carry(&alice, other, space).await;
    }
    assert_eq!(state(&bob, space).await, soon(&[FOR_TESTS], &[&carol]));
    assert_eq!(
        state(&dave, space).await,
        UpdateState::default(),
        "dave has it"
    );
    assert_eq!(reports(&mut bobs, space).await, ["changed"]);
    needs(&carol, space, &[]).await;
    carry(&carol, &bob, space).await;
    assert_eq!(state(&bob, space).await, UpdateState::default());
    assert_eq!(reports(&mut bobs, space).await, ["changed"], "back to none");

    // Demotion, and raised again.
    needs(&carol, space, &[FOR_TESTS]).await;
    carry(&carol, &bob, space).await;
    carry(&carol, &alice, space).await;
    assert_eq!(state(&bob, space).await.need, UpdateNeed::Soon);
    let carol_ref = MemberRef::device(carol.engine().device_id());
    alice
        .engine()
        .set_level(space, carol_ref, Level::Write)
        .await
        .unwrap();
    carry(&alice, &bob, space).await;
    assert_eq!(state(&bob, space).await, UpdateState::default());
    alice.engine().raise(space, carol_ref, 10).await.unwrap();
    carry(&alice, &bob, space).await;
    assert_eq!(state(&bob, space).await, soon(&[FOR_TESTS], &[&carol]));
    assert_eq!(
        reports(&mut bobs, space).await,
        ["changed", "changed", "changed"]
    );

    // Removal.
    alice.engine().remove(space, carol_ref).await.unwrap();
    carry(&alice, &bob, space).await;
    carry(&alice, &dave, space).await;
    assert_eq!(state(&bob, space).await, UpdateState::default());
    assert_eq!(reports(&mut bobs, space).await, ["changed"]);
    assert_eq!(reports(&mut daves, space).await, Vec::<&str>::new());
}

/// A writer's need counts for nothing; two administrators' needs add up,
/// each feature with whoever asked for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_writers_need_is_ignored_and_administrators_needs_add_up() {
    let alice = device(11).await;
    let bob = device(12).await;
    let carol = device(13).await;
    let space = shared(&alice, &[(&bob, Level::Write), (&carol, Level::Administer)]).await;
    needs(&bob, space, &[FOR_TESTS]).await;
    carry(&bob, &alice, space).await;
    assert_eq!(state(&alice, space).await, UpdateState::default());
    needs(&alice, space, &[1000]).await;
    needs(&carol, space, &[1000, FOR_TESTS]).await;
    carry(&carol, &alice, space).await;
    carry(&alice, &bob, space).await;
    assert_eq!(
        state(&bob, space).await,
        soon(&[1000, FOR_TESTS], &[&alice, &carol])
    );
}

/// Content a reader cannot read is ignored whole, the unit valid and the
/// device's statement before it standing; one with keys a later document
/// adds, or with no `has`, is read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_statement_it_cannot_read_is_ignored_and_one_with_later_keys_is_read() {
    let alice = device(14).await;
    let bob = device(15).await;
    let space = shared(&alice, &[(&bob, Level::Write)]).await;
    needs(&alice, space, &[FOR_TESTS]).await;
    let unsorted = write_statement(&alice, space, vec![0xa1, 0x02, 0x82, 0x02, 0x01]).await;
    let too_long = write_statement(&alice, space, vec![0x80; 4097]).await;
    carry(&alice, &bob, space).await;
    assert!(valid(&bob, space, unsorted).await);
    assert!(valid(&bob, space, too_long).await);
    assert_eq!(state(&bob, space).await, soon(&[FOR_TESTS], &[&alice]));

    // {2: [1000], 3: [1], 40: {1: "x"}}: no `has`, and keys 3 and 40.
    let later = frasil_base::cbor::Value::Map(
        [
            (
                2,
                frasil_base::cbor::Value::Array(vec![frasil_base::cbor::Value::Unsigned(1000)]),
            ),
            (
                3,
                frasil_base::cbor::Value::Array(vec![frasil_base::cbor::Value::Unsigned(1)]),
            ),
            (
                40,
                frasil_base::cbor::Value::Map(
                    [(1, frasil_base::cbor::Value::Text("x".into()))].into(),
                ),
            ),
        ]
        .into(),
    )
    .encode();
    write_statement(&alice, space, later).await;
    carry(&alice, &bob, space).await;
    assert_eq!(state(&bob, space).await, soon(&[1000], &[&alice]));
}

/// A later version's checkpoint makes the state `Now`, exactly when the
/// device needs a later version, with the features announced still
/// listed; the report of `Now` comes first, then the change.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn now_is_exactly_needing_a_later_version() {
    let alice = device(16).await;
    let bob = device(17).await;
    let space = shared(&alice, &[(&bob, Level::Write)]).await;
    needs(&alice, space, &[FOR_TESTS]).await;
    carry(&alice, &bob, space).await;
    let mut bobs = bob.events();
    assert_eq!(
        reports(&mut bobs, space).await,
        ["changed"],
        "a new holder reports it first"
    );
    let me = alice.engine().device_id();
    LATER_RECORD_KEY
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(me);
    let proposed = alice.engine().propose_checkpoint(space).await;
    LATER_RECORD_KEY
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .remove(&me);
    proposed.unwrap();
    carry(&alice, &bob, space).await;
    let now = state(&bob, space).await;
    assert_eq!(now.need, UpdateNeed::Now);
    assert_eq!(now.missing, [FOR_TESTS]);
    assert_eq!(reports(&mut bobs, space).await, ["now", "changed"]);
}

/// A fresh directory for a test's device.
fn fresh_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("frasil-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// The state is read again when the device opens, and a holder made then
/// reports it first, once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn soon_is_read_again_and_reported_after_a_restart() {
    let dir = fresh_dir("update-state-restart");
    let open = || {
        Device::open_with(
            Storage::directory(&dir),
            &[19; 32],
            Options::new().never_restored(),
        )
    };
    let alice = device(18).await;
    let bob = open().await.unwrap();
    let space = shared(&alice, &[(&bob, Level::Write)]).await;
    needs(&alice, space, &[FOR_TESTS]).await;
    carry(&alice, &bob, space).await;
    assert_eq!(state(&bob, space).await, soon(&[FOR_TESTS], &[&alice]));
    bob.close().await.unwrap();
    let bob = open().await.unwrap();
    let mut bobs = bob.events();
    assert_eq!(reports(&mut bobs, space).await, ["changed"]);
    assert_eq!(state(&bob, space).await, soon(&[FOR_TESTS], &[&alice]));
    bob.close().await.unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

/// A statement unit a checkpoint made late still counts, and is not
/// re-submitted: only the administrator's other late unit is, whether the
/// device's own upkeep or the call below re-submits it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_statement_counts_and_is_not_resubmitted() {
    let alice = device(20).await;
    let carol = device(21).await;
    let space = shared(&alice, &[(&carol, Level::Administer)]).await;
    let doc = alice.engine().new_document().unwrap();
    edit(&alice, space, &doc, "a").await;
    carry(&alice, &carol, space).await;
    let statement = needs(&carol, space, &[FOR_TESTS]).await;
    edit(&carol, space, &doc, "b").await;
    let me = carol.engine().device_id();
    let edited = carol
        .engine()
        .read(&space, |r| r.log().unwrap().chain_rev(&me).next())
        .await
        .unwrap()
        .unwrap();
    let checkpoint = alice.engine().propose_checkpoint(space).await.unwrap();
    carry(&carol, &alice, space).await;
    carry(&alice, &carol, space).await;
    // Carol's vote: anything she writes after the checkpoint.
    edit(&carol, space, &doc, "c").await;
    carry(&carol, &alice, space).await;
    carry(&alice, &carol, space).await;
    let class = alice
        .engine()
        .read(&space, |r| {
            r.status(&statement)
                .and_then(|s| s.class())
                .map(frasil_base::errors::Class::name)
        })
        .await
        .unwrap();
    assert_eq!(
        class,
        Some("Late"),
        "the checkpoint {checkpoint:?} makes it late"
    );
    assert_eq!(state(&alice, space).await, soon(&[FOR_TESTS], &[&carol]));
    carol.engine().resubmit_late_units(space).await.unwrap();
    // Of carol's late units, the edit is re-submitted, and only statement
    // units, of her features and her key set, are left.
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
        "{left:?}"
    );
    assert!(
        left.iter().all(|(id, type_)| *id != edited
            && [types::FEATURES, types::KEY_SET].contains(&type_.as_str())),
        "{left:?}"
    );
}

/// A restricted space reads its own statements: a need announced in it
/// shows there and not in its parent, and one in the parent not in it.
#[cfg(feature = "ext-restricted-spaces")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restricted_space_reads_its_own_statements() {
    let alice = device(22).await;
    let bob = device(23).await;
    let parent = shared(&alice, &[(&bob, Level::Write)]).await;
    let restricted = alice.engine().create_restricted(parent).await.unwrap();
    grant(&alice, restricted, &bob, Level::Write).await;
    carry(&alice, &bob, restricted).await;
    needs(&alice, restricted, &[FOR_TESTS]).await;
    carry(&alice, &bob, restricted).await;
    assert_eq!(state(&bob, restricted).await, soon(&[FOR_TESTS], &[&alice]));
    assert_eq!(state(&bob, parent).await, UpdateState::default());
    needs(&alice, parent, &[1000]).await;
    carry(&alice, &bob, parent).await;
    assert_eq!(state(&bob, parent).await, soon(&[1000], &[&alice]));
    assert_eq!(state(&bob, restricted).await, soon(&[FOR_TESTS], &[&alice]));
    // This build has restricted spaces: a need of them is not missing.
    needs(&alice, parent, &[frasil_units::features::RESTRICTED_SPACES]).await;
    carry(&alice, &bob, parent).await;
    assert_eq!(state(&bob, parent).await, UpdateState::default());
}

/// A partial replica holds the system stream, and reads statements as a
/// full one does.
#[cfg(feature = "partial-replicas")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_partial_replica_reads_statements() {
    let alice = device(24).await;
    let bob = Device::open_with(
        Storage::Memory,
        &[25; 32],
        Options::new().never_restored().partial(),
    )
    .await
    .unwrap();
    let space = shared(&alice, &[(&bob, Level::Write)]).await;
    let doc = alice.engine().new_document().unwrap();
    edit(&alice, space, &doc, "a").await;
    needs(&alice, space, &[FOR_TESTS]).await;
    carry(&alice, &bob, space).await;
    assert_eq!(state(&bob, space).await, soon(&[FOR_TESTS], &[&alice]));
    needs(&alice, space, &[]).await;
    carry(&alice, &bob, space).await;
    assert_eq!(state(&bob, space).await, UpdateState::default());
}

/// The signed bytes of an event `device` holds in `space`.
async fn signed(device: &Device, space: EventId, id: EventId) -> Vec<u8> {
    device
        .engine()
        .read(&space, |r| r.event(id).map(frasil_events::Event::signed))
        .await
        .unwrap()
        .unwrap()
}

/// Calls `events.next()` while the device's lock is held, so that each
/// call is cancelled where it waits on the lock, as an application's
/// timeout or `select!` would cancel it.
async fn cancelled_while_locked(device: &Device, events: &mut Events) {
    let guard = device.engine().lock().await;
    for _ in 0..20 {
        let _ = tokio::time::timeout(Duration::from_millis(30), events.next()).await;
    }
    drop(guard);
}

/// A call to `next()` cancelled while it takes a change loses nothing: the
/// next call reports it, both `Soon` and `Now`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancelled_call_loses_no_change() {
    let alice = device(30).await;
    let bob = device(31).await;
    let space = shared(&alice, &[(&bob, Level::Write)]).await;
    let mut bobs = bob.events();
    assert!(reports(&mut bobs, space).await.is_empty());
    needs(&alice, space, &[FOR_TESTS]).await;
    carry(&alice, &bob, space).await;
    cancelled_while_locked(&bob, &mut bobs).await;
    assert_eq!(reports(&mut bobs, space).await, ["changed"]);

    let me = alice.engine().device_id();
    LATER_RECORD_KEY
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(me);
    let proposed = alice.engine().propose_checkpoint(space).await;
    LATER_RECORD_KEY
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .remove(&me);
    proposed.unwrap();
    carry(&alice, &bob, space).await;
    assert_eq!(state(&bob, space).await.need, UpdateNeed::Now);
    cancelled_while_locked(&bob, &mut bobs).await;
    assert_eq!(reports(&mut bobs, space).await, ["now", "changed"]);
}

/// A statement a device holds before it is granted, unread, is read once
/// the grant brings it the space's keys.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_statement_held_before_the_grant_is_read_after_it() {
    let alice = device(32).await;
    let bob = device(33).await;
    let space = alice.engine().create_space().await.unwrap();
    needs(&alice, space, &[FOR_TESTS]).await;
    bob.engine().follow(space).await;
    bob.engine()
        .ingest(space, alice.engine().events(&space).await)
        .await
        .unwrap();
    assert_eq!(
        bob.engine().update_state(&space).await.unwrap(),
        UpdateState::default()
    );
    grant(&alice, space, &bob, Level::Write).await;
    carry(&alice, &bob, space).await;
    assert_eq!(state(&bob, space).await, soon(&[FOR_TESTS], &[&alice]));
}

/// In a restricted space, a statement sealed under a state of the parent
/// that the replica holds no key of yet is read once the parent's key
/// arrives through the parent, whichever log comes first.
#[cfg(feature = "ext-restricted-spaces")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restricted_statement_is_read_once_the_parents_key_arrives() {
    let alice = device(34).await;
    let bob = device(35).await;
    let carol = device(36).await;
    let parent = shared(&alice, &[(&bob, Level::Write), (&carol, Level::Write)]).await;
    let restricted = alice.engine().create_restricted(parent).await.unwrap();
    grant(&alice, restricted, &bob, Level::Write).await;
    carry(&alice, &bob, restricted).await;
    carry(&alice, &bob, parent).await;
    // A removal in the parent rotates its key, which the restricted space
    // seals under from then on.
    alice
        .engine()
        .remove(parent, MemberRef::device(carol.engine().device_id()))
        .await
        .unwrap();
    let statement = needs(&alice, restricted, &[FOR_TESTS]).await;
    carry(&alice, &bob, restricted).await;
    assert_eq!(state(&bob, restricted).await, UpdateState::default());
    carry(&alice, &bob, parent).await;
    assert!(valid(&bob, restricted, statement).await);
    assert_eq!(state(&bob, restricted).await, soon(&[FOR_TESTS], &[&alice]));
}

/// Placed events the log takes back, as when a stub it placed goes, are
/// no mark of how far the replica looked: a statement placed after them
/// is read, however many events are placed with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_statement_placed_after_events_were_taken_back_is_read() {
    let alice = device(37).await;
    let bob = device(38).await;
    let carol = device(39).await;
    let space = shared(&alice, &[(&bob, Level::Write), (&carol, Level::Write)]).await;
    let doc = carol.engine().new_document().unwrap();
    for _ in 0..4 {
        edit(&carol, space, &doc, "c").await;
    }
    let me = carol.engine().device_id();
    let carols: Vec<frasil_events::Event> = carol
        .engine()
        .events(&space)
        .await
        .into_iter()
        .map(|bytes| frasil_events::decode(&bytes).unwrap())
        .filter(|e| *e.author() == me && e.kind() == frasil_events::kind::UNIT)
        .collect();
    let first = carols.iter().min_by_key(|e| e.seq()).unwrap().clone();
    let height = carol
        .engine()
        .read(&space, |r| r.log().unwrap().height(first.id()).unwrap())
        .await
        .unwrap();
    // Bob holds carol's first unit as a stub, and the rest whole.
    {
        let mut state = bob.engine().lock().await;
        let log = state
            .replicas
            .get_mut(&space)
            .unwrap()
            .log_for_tests()
            .unwrap();
        log.add_stub(frasil_events::Stub {
            id: first.id(),
            author: *first.author(),
            seq: first.seq(),
            height,
            kind: first.kind(),
            cuts: Default::default(),
        });
    }
    let rest: Vec<Vec<u8>> = carol
        .engine()
        .events(&space)
        .await
        .into_iter()
        .filter(|bytes| frasil_events::decode(bytes).unwrap().id() != first.id())
        .collect();
    bob.engine().ingest(space, rest).await.unwrap();
    assert_eq!(state(&bob, space).await, UpdateState::default());
    // The stub goes, and the units resting on it with it.
    {
        let mut state = bob.engine().lock().await;
        let gone = state
            .replicas
            .get_mut(&space)
            .unwrap()
            .log_for_tests()
            .unwrap()
            .retract_stubs([first.id()]);
        assert!(gone.len() >= 4, "{gone:?}");
    }
    // As many events arrive as were taken back, and more, the statement
    // among the first.
    needs(&alice, space, &[FOR_TESTS]).await;
    let other = alice.engine().new_document().unwrap();
    for _ in 0..6 {
        edit(&alice, space, &other, "a").await;
    }
    carry(&alice, &bob, space).await;
    assert_eq!(state(&bob, space).await, soon(&[FOR_TESTS], &[&alice]));
}

/// The need of an administrator whose device forked counts no more: its
/// statements cannot be ordered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_forked_administrators_need_does_not_count() {
    use crate::advanced::{AdapterRegistry, Engine, MemorySlot, MemoryStore, Platform, Store};
    use frasil_store::{Commit, DeviceBoundSlot};
    use std::sync::Arc;
    let alice = device(40).await;
    let bob = device(41).await;
    let store = Arc::new(MemoryStore::new());
    let slot: Arc<dyn DeviceBoundSlot> = Arc::new(MemorySlot::new());
    let registry = AdapterRegistry::with_builtins();
    let (carol, sealed) = Engine::create(
        Platform::new(store.clone(), slot.clone()),
        &[42; 32],
        registry.clone(),
    )
    .await
    .unwrap();
    let space = shared(&alice, &[(&bob, Level::Write)]).await;
    alice
        .engine()
        .grant_device_at(
            space,
            carol.public_keys().clone(),
            Level::Administer,
            Some(10),
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    carol.follow(space).await;
    carol
        .ingest(space, alice.engine().events(&space).await)
        .await
        .unwrap();
    let statement = |needs: Vec<Feature>| {
        FeatureStatement {
            has: Some(Vec::new()),
            needs,
        }
        .encode()
    };
    carol
        .write_system(space, types::FEATURES, statement(vec![FOR_TESTS]))
        .await
        .unwrap();
    bob.engine()
        .ingest(space, alice.engine().events(&space).await)
        .await
        .unwrap();
    bob.engine()
        .ingest(space, carol.events(&space).await)
        .await
        .unwrap();
    let carols = carol.device_id();
    assert_eq!(state(&bob, space).await.need, UpdateNeed::Soon);

    // Carol states again, then, restored from a backup taken before,
    // states something else at the same `seq`: her chain forks.
    let saved = store.scan(&[]).await.unwrap();
    let one = carol
        .write_system(space, types::FEATURES, statement(vec![FOR_TESTS]))
        .await
        .unwrap();
    let one = carol
        .read(&space, |r| r.event(one).map(frasil_events::Event::signed))
        .await
        .unwrap()
        .unwrap();
    drop(carol);
    let restored = Arc::new(MemoryStore::new());
    assert!(
        restored
            .commit(&Commit::new(saved, Vec::new()))
            .await
            .unwrap()
    );
    let carol = Engine::open(Platform::new(restored, slot), &sealed, &[42; 32], registry)
        .await
        .unwrap();
    carol.synced(&space).await.unwrap();
    let two = carol
        .write_system(space, types::FEATURES, statement(vec![1000]))
        .await
        .unwrap();
    let two = carol
        .read(&space, |r| r.event(two).map(frasil_events::Event::signed))
        .await
        .unwrap()
        .unwrap();
    bob.engine().ingest(space, vec![one, two]).await.unwrap();
    assert!(
        bob.engine()
            .read(&space, |r| r.forked(&carols))
            .await
            .unwrap()
    );
    assert_eq!(state(&bob, space).await, UpdateState::default());
}

/// Each feature numbered 1 to 4 that this build has is not missing; one
/// it lacks is. Feature 4 is in every build.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_numbered_features_this_build_has_are_not_missing() {
    use frasil_units::features::{
        ADMINISTRATOR_SLOTS, INVITE_LINKS, RESTRICTED_SPACES, UNHOSTED_SPACES,
    };
    let alice = device(43).await;
    let bob = device(44).await;
    let space = shared(&alice, &[(&bob, Level::Write)]).await;
    needs(
        &alice,
        space,
        &[
            INVITE_LINKS,
            RESTRICTED_SPACES,
            UNHOSTED_SPACES,
            ADMINISTRATOR_SLOTS,
            1000,
        ],
    )
    .await;
    carry(&alice, &bob, space).await;
    let lacks: Vec<Feature> = [
        (cfg!(feature = "ext-invite-links"), INVITE_LINKS),
        (cfg!(feature = "ext-restricted-spaces"), RESTRICTED_SPACES),
        (cfg!(feature = "ext-unhosted-spaces"), UNHOSTED_SPACES),
        (true, ADMINISTRATOR_SLOTS),
        (false, 1000),
    ]
    .into_iter()
    .filter_map(|(built, feature)| (!built).then_some(feature))
    .collect();
    assert_eq!(state(&bob, space).await, soon(&lacks, &[&alice]));
}

/// A change of the features missing alone, or of the administrators that
/// asked alone, is reported.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_of_what_is_missing_or_who_asked_alone_is_reported() {
    let alice = device(45).await;
    let bob = device(46).await;
    let carol = device(47).await;
    let space = shared(&alice, &[(&bob, Level::Write), (&carol, Level::Administer)]).await;
    let mut bobs = bob.events();
    needs(&alice, space, &[1000]).await;
    carry(&alice, &bob, space).await;
    assert_eq!(reports(&mut bobs, space).await, ["changed"]);
    needs(&carol, space, &[1000]).await;
    carry(&carol, &bob, space).await;
    assert_eq!(state(&bob, space).await, soon(&[1000], &[&alice, &carol]));
    assert_eq!(reports(&mut bobs, space).await, ["changed"], "who asked");
    needs(&alice, space, &[1000, FOR_TESTS]).await;
    carry(&alice, &bob, space).await;
    assert_eq!(
        state(&bob, space).await,
        soon(&[1000, FOR_TESTS], &[&alice, &carol])
    );
    assert_eq!(
        reports(&mut bobs, space).await,
        ["changed"],
        "what is missing"
    );
}

/// A space of `granter`'s whose administrator announced a need, held for
/// the application at `member`, whose `events` read before it arrived and
/// report nothing of it while it is held.
#[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
async fn held_with_a_need(granter: &Device, member: &Device, events: &mut Events) -> EventId {
    let (engine, theirs) = (granter.engine(), member.engine());
    let space = engine.create_space().await.unwrap();
    assert!(reports(events, space).await.is_empty());
    needs(granter, space, &[FOR_TESTS]).await;
    let grant = engine
        .grant_device(
            space,
            theirs.public_keys().clone(),
            Level::Read,
            HistoryMode::WithHistory,
            Via::Link,
        )
        .await
        .unwrap();
    theirs.follow(space).await;
    theirs
        .ingest(space, engine.events(&space).await)
        .await
        .unwrap();
    let taken = theirs.check_followed(space).await;
    let welcome = crate::holding_tests::welcome(space, grant, engine);
    let _ = theirs.settle_received(&welcome, &taken, Ok(())).await;
    assert!(theirs.is_held(&space).await);
    assert_eq!(
        theirs.update_state(&space).await.unwrap(),
        soon(&[FOR_TESTS], &[granter])
    );
    assert!(
        reports(events, space).await.is_empty(),
        "nothing while held"
    );
    space
}

#[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
async fn holding_device(key: u8) -> Device {
    Device::open_with(
        Storage::Memory,
        &[key; 32],
        Options::new()
            .never_restored()
            .welcome_policy(crate::WelcomePolicy::HoldUnrequested),
    )
    .await
    .unwrap()
}

/// A space held for the application is not reported while it is held,
/// and is once the application accepts it.
#[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_held_space_is_reported_once_accepted() {
    let granter = device(48).await;
    let member = holding_device(49).await;
    let mut events = member.events();
    let space = held_with_a_need(&granter, &member, &mut events).await;
    member
        .accept_welcome(crate::SpaceId::of(space))
        .await
        .unwrap();
    assert_eq!(reports(&mut events, space).await, ["changed"]);
}

/// The call that takes a held space's acceptance, cancelled, loses
/// nothing: the next call reports it.
#[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancelled_call_loses_no_accepted_space() {
    let granter = device(56).await;
    let member = holding_device(57).await;
    let mut events = member.events();
    let space = held_with_a_need(&granter, &member, &mut events).await;
    member
        .accept_welcome(crate::SpaceId::of(space))
        .await
        .unwrap();
    cancelled_while_locked(&member, &mut events).await;
    assert_eq!(reports(&mut events, space).await, ["changed"]);
}

/// A holder that fell behind the changes reads what it missed: the change
/// of a space it never heard of, among more changes of another than it
/// keeps.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_holder_that_fell_behind_reports_what_it_missed() {
    let alice = device(50).await;
    let bob = device(51).await;
    let first = shared(&alice, &[(&bob, Level::Write)]).await;
    let second = shared(&alice, &[(&bob, Level::Write)]).await;
    let mut bobs = bob.events();
    assert!(reports(&mut bobs, first).await.is_empty());
    needs(&alice, first, &[FOR_TESTS]).await;
    carry(&alice, &bob, first).await;
    // Each statement in turn changes what the second space is missing.
    needs(&alice, second, &[1000]).await;
    carry(&alice, &bob, second).await;
    let mut more = Vec::new();
    for round in 0..300u16 {
        more.push(needs(&alice, second, &[1001 + round % 2]).await);
    }
    for id in more {
        let bytes = signed(&alice, second, id).await;
        bob.engine().ingest(second, vec![bytes]).await.unwrap();
    }
    assert_eq!(state(&bob, second).await.need, UpdateNeed::Soon);
    assert_eq!(reports(&mut bobs, first).await, ["changed"]);
}

/// A space the device forgets is reported no more: forgetting it is no
/// change of what it needs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_forgotten_space_is_reported_no_more() {
    let alice = device(52).await;
    let bob = device(53).await;
    let space = shared(&alice, &[(&bob, Level::Write)]).await;
    needs(&alice, space, &[FOR_TESTS]).await;
    carry(&alice, &bob, space).await;
    let mut bobs = bob.events();
    assert_eq!(reports(&mut bobs, space).await, ["changed"]);
    bob.engine().forget_space(&space).await.unwrap();
    assert!(reports(&mut bobs, space).await.is_empty());
    let mut fresh = bob.events();
    assert!(reports(&mut fresh, space).await.is_empty());
}

/// Forgetting what came before a checkpoint makes the log anew: a
/// statement placed after it is read, however many events are placed with
/// it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_statement_placed_after_forgetting_is_read() {
    let alice = device(54).await;
    let bob = device(55).await;
    let space = shared(&alice, &[(&bob, Level::Write)]).await;
    let doc = alice.engine().new_document().unwrap();
    for _ in 0..3 {
        edit(&alice, space, &doc, "a").await;
    }
    alice.engine().propose_checkpoint(space).await.unwrap();
    carry(&alice, &bob, space).await;
    assert_eq!(state(&bob, space).await, UpdateState::default());
    let dropped = bob.engine().forget_before_checkpoint(space).await.unwrap();
    assert!(dropped > 0);
    needs(&alice, space, &[FOR_TESTS]).await;
    for _ in 0..40 {
        edit(&alice, space, &doc, "a").await;
    }
    carry(&alice, &bob, space).await;
    assert_eq!(state(&bob, space).await, soon(&[FOR_TESTS], &[&alice]));
}
