//! Welcomes declined on another device of the person (admission.md, 3.10
//! Welcomes, "The person's other devices"): the notice in the personal
//! space, what the other device does with it in one commit, the notices it
//! refuses and those it reads again, what a decline sends none for, a
//! notice that names the device's own grant, a restart that finishes a
//! forget, and the bounds in time and number.

use crate::advanced::{AdapterRegistry, DeviceBoundSlot, Engine, ManualClock, MemorySlot};
use crate::advanced::{MemoryStore, Platform};
use crate::device::WelcomeNews;
use crate::holding_tests::welcome;
use crate::{Level, WelcomePolicy};
use frasil_admission::notice::{DeclineNotice, MAX_NOTICES, NOTICE_LIFETIME, NOTICE_SKEW};
use frasil_events::EventId;
use frasil_space::{HistoryMode, MemberRef, Via};
use frasil_store::tables::{Table, TableValue};
use frasil_store::{NoticeDid, NoticeRecord};
use frasil_units::types::WELCOME_DECLINED;
use std::sync::Arc;

/// The wall clock the devices start at: 2026-10-21.
const NOW: u64 = 1_792_540_800;

/// A peer the welcome named.
const PEER: &str = "https://peer.example";

/// A device on a store of its own.
async fn device(key: u8, clock: &Arc<ManualClock>, policy: WelcomePolicy) -> Engine {
    let platform = Platform::memory().with_clock(clock.clone());
    let engine = Engine::create(platform, &[key; 32], AdapterRegistry::with_builtins())
        .await
        .expect("a device")
        .0;
    engine.set_welcome_policy(policy);
    engine
}

/// A stranger, and a person's two devices, a laptop that made the person
/// and a phone it added, each holding unrequested welcomes. The phone
/// follows the personal space, on a store that outlasts it.
struct Two {
    stranger: Engine,
    laptop: Engine,
    phone: Engine,
    person: [u8; 32],
    personal: EventId,
    /// What opens the phone again.
    phone_platform: Platform,
    phone_sealed: Vec<u8>,
    phone_key: u8,
}

impl Two {
    async fn new(key: u8, clock: &Arc<ManualClock>) -> Self {
        Self::with_policy(key, clock, WelcomePolicy::HoldUnrequested).await
    }

    async fn with_policy(key: u8, clock: &Arc<ManualClock>, policy: WelcomePolicy) -> Self {
        let store = Arc::new(MemoryStore::new());
        let slot: Arc<dyn DeviceBoundSlot> = Arc::new(MemorySlot::new());
        let phone_platform = Platform::new(store, slot).with_clock(clock.clone());
        let phone_key = key + 2;
        let (phone, _) = Engine::create(
            phone_platform.clone(),
            &[phone_key; 32],
            AdapterRegistry::with_builtins(),
        )
        .await
        .unwrap();
        phone.set_welcome_policy(policy);
        let stranger = device(key, clock, WelcomePolicy::FollowAll).await;
        let laptop = device(key + 1, clock, WelcomePolicy::HoldUnrequested).await;
        let person = laptop.make_person(&[key + 1; 32]).await.unwrap().person;
        let (keys, proof) = phone.list_keys(&person, &laptop.device_id());
        laptop.add_device(keys, proof).await.unwrap();
        let phone_sealed = phone
            .adopt_person(person, laptop.list_events(&person).await, &[phone_key; 32])
            .await
            .unwrap()
            .to_vec();
        stranger
            .receive_list(laptop.list_events(&person).await)
            .await
            .unwrap();
        let personal = laptop.personal_space().await.expect("the personal space");
        phone.follow(personal).await;
        phone
            .ingest(personal, laptop.events(&personal).await)
            .await
            .unwrap();
        phone.find_personal_space().await;
        assert_eq!(phone.personal_space().await, Some(personal));
        Self {
            stranger,
            laptop,
            phone,
            person,
            personal,
            phone_platform,
            phone_sealed,
            phone_key,
        }
    }

    /// Opens the phone again on its store, as after a restart.
    async fn reopen_phone(&mut self, policy: WelcomePolicy) {
        self.phone = Engine::open_as(
            self.phone_platform.clone(),
            &self.phone_sealed,
            &[self.phone_key; 32],
            Some(self.person),
            AdapterRegistry::with_builtins(),
        )
        .await
        .unwrap();
        self.phone.set_welcome_policy(policy);
    }

    /// A space the stranger grants the person at write, which `to` holds
    /// through the person: the space and the grant.
    async fn grant_person(&self) -> (EventId, EventId) {
        let space = self.stranger.create_space().await.unwrap();
        let grant = self
            .stranger
            .grant_person(
                space,
                self.person,
                Level::Write,
                HistoryMode::WithHistory,
                Via::Link,
            )
            .await
            .unwrap();
        (space, grant)
    }

    /// `to` follows `space` and takes its welcome naming `grant`.
    async fn hold(&self, to: &Engine, space: EventId, grant: EventId) {
        to.follow(space).await;
        to.ingest(space, self.stranger.events(&space).await)
            .await
            .unwrap();
        let taken = to.check_followed(space).await;
        let _ = to
            .settle_received_held(&welcome(space, grant, &self.stranger), &taken, Ok(()))
            .await;
    }

    /// A space both devices hold through the person: the space and the
    /// grant.
    async fn held_by_both(&self) -> (EventId, EventId) {
        let (space, grant) = self.grant_person().await;
        self.hold(&self.laptop, space, grant).await;
        self.hold(&self.phone, space, grant).await;
        assert!(self.laptop.is_held(&space).await && self.phone.is_held(&space).await);
        (space, grant)
    }

    /// The phone syncs the personal space from the laptop.
    async fn sync(&self) {
        self.phone
            .ingest(self.personal, self.laptop.events(&self.personal).await)
            .await
            .unwrap();
    }

    /// The decline notices the personal space carries at the laptop.
    async fn notices_written(&self) -> Vec<DeclineNotice> {
        self.laptop
            .read(&self.personal, |replica| {
                replica.system_contents(WELCOME_DECLINED)
            })
            .await
            .unwrap()
            .iter()
            .map(|signed| DeclineNotice::read(signed).unwrap())
            .collect()
    }
}

/// The `notice` records at rest.
async fn records(engine: &Engine) -> Vec<([u8; 16], NoticeRecord)> {
    let state = engine.lock().await;
    state
        .vault
        .scan_device(Table::Notice)
        .await
        .unwrap()
        .into_iter()
        .map(|(item, value)| match value {
            TableValue::Notice(record) => (item.try_into().unwrap(), record),
            other => panic!("{other:?}"),
        })
        .collect()
}

/// What `rx` was told since it last looked.
fn told(rx: &mut tokio::sync::broadcast::Receiver<WelcomeNews>) -> Vec<WelcomeNews> {
    let mut out = Vec::new();
    while let Ok(news) = rx.try_recv() {
        out.push(news);
    }
    out
}

/// The laptop declines a space both devices hold through the person: it
/// writes one notice in the personal space, naming the person's grants.
/// The phone takes it as the personal space syncs: in one commit, a
/// `notice` record and the space's entry on the forgotten list; then the
/// space is forgotten as ignoring does, its slot freed, the application
/// told once, and the phone lists no decline of its own. Taking the
/// personal space again changes nothing.
#[tokio::test]
async fn another_device_forgets_a_held_space_its_sibling_declined() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let two = Two::new(1, &clock).await;
    let (space, grant) = two.held_by_both().await;
    let mut news = two.phone.subscribe_welcomes();

    two.laptop
        .decline_held(space, &[PEER.to_owned()])
        .await
        .unwrap();
    let written = two.notices_written().await;
    assert_eq!(written.len(), 1);
    let notice = &written[0];
    assert_eq!(notice.space, space.0);
    assert_eq!(notice.grants, vec![grant]);
    assert_eq!(notice.senior, grant);
    assert_eq!(notice.person, two.person);
    assert_eq!(notice.device, two.laptop.device_id());
    assert_eq!(notice.expires_at, NOW + NOTICE_LIFETIME);
    assert!(two.phone.is_held(&space).await, "until the phone syncs");

    two.sync().await;
    assert!(!two.phone.is_held(&space).await);
    assert!(two.phone.read(&space, |_| ()).await.is_err(), "forgotten");
    assert_eq!(told(&mut news), [WelcomeNews::DeclinedElsewhere(space)]);
    assert!(
        two.phone.declines().await.is_empty(),
        "not the phone's decline"
    );
    let entry = two.phone.forgotten_entry(&space).await.expect("listed");
    assert!(entry.0.contains(&grant));
    let kept = records(&two.phone).await;
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].0, notice.notice);
    assert_eq!(kept[0].1.space, space.0);
    assert_eq!(kept[0].1.grants, vec![grant.0]);
    assert_eq!(kept[0].1.expires_at, notice.expires_at);

    two.sync().await;
    two.phone.take_notices().await.unwrap();
    assert!(told(&mut news).is_empty(), "told once");
    assert_eq!(records(&two.phone).await.len(), 1);
}

/// The hold `T` of a held space.
async fn hold_since(engine: &Engine, space: &EventId) -> u64 {
    engine
        .lock()
        .await
        .holding
        .space(space)
        .expect("held")
        .since
}

/// The laptop declines a space before the phone has its welcome: the phone
/// puts the space on its forgotten list under the person's senior grant,
/// and the welcome that then arrives is forgotten with nothing held.
#[tokio::test]
async fn a_notice_before_the_welcome_keeps_the_welcome_from_being_held() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let two = Two::new(11, &clock).await;
    let (space, grant) = two.grant_person().await;
    two.hold(&two.laptop, space, grant).await;
    let mut news = two.phone.subscribe_welcomes();
    two.laptop
        .decline_held(space, &[PEER.to_owned()])
        .await
        .unwrap();

    two.sync().await;
    assert_eq!(
        two.phone.forgotten_entry(&space).await,
        Some((vec![grant], Vec::new()))
    );
    assert_eq!(records(&two.phone).await.len(), 1);
    assert!(told(&mut news).is_empty(), "nothing held was forgotten");
    assert!(
        !two.phone.forgotten_knows(&space, &grant).await,
        "a notice's entry: its welcome is checked first"
    );

    two.hold(&two.phone, space, grant).await;
    assert!(!two.phone.is_held(&space).await);
    assert!(two.phone.held_spaces().await.is_empty());
    assert!(
        two.phone.forgotten_knows(&space, &grant).await,
        "confirmed by the welcome's check"
    );
}

/// A space the phone accepted is its own: the notice leaves it as it is,
/// and the application hears nothing.
#[tokio::test]
async fn a_notice_leaves_an_accepted_space_alone() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let two = Two::new(21, &clock).await;
    let (space, _) = two.held_by_both().await;
    two.phone.accept_held(&space).await.unwrap();
    let mut news = two.phone.subscribe_welcomes();
    two.laptop
        .decline_held(space, &[PEER.to_owned()])
        .await
        .unwrap();

    two.sync().await;
    assert!(two.phone.spaces().await.contains(&space));
    assert!(two.phone.read(&space, |_| ()).await.is_ok());
    assert!(two.phone.forgotten_entry(&space).await.is_none());
    assert!(told(&mut news).is_empty());
    assert_eq!(records(&two.phone).await.len(), 1, "taken all the same");
}

/// A space the phone holds through a grant the notice does not name, a
/// grant of its own device beside the person's, stays held.
#[tokio::test]
async fn a_space_held_under_another_grant_stays_held() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let two = Two::new(31, &clock).await;
    let (space, grant) = two.grant_person().await;
    two.stranger
        .grant_device(
            space,
            two.phone.public_keys().clone(),
            Level::Read,
            HistoryMode::WithHistory,
            Via::Link,
        )
        .await
        .unwrap();
    two.hold(&two.laptop, space, grant).await;
    two.hold(&two.phone, space, grant).await;
    assert!(two.phone.is_held(&space).await);
    let mut news = two.phone.subscribe_welcomes();
    two.laptop
        .decline_held(space, &[PEER.to_owned()])
        .await
        .unwrap();

    two.sync().await;
    assert!(two.phone.is_held(&space).await);
    assert!(told(&mut news).is_empty());
    assert_eq!(records(&two.phone).await.len(), 1);
}

/// Once the notice forgot the space, a new grant's welcome holds it
/// again, later than the notice was taken; the notice read again, as the
/// phone reopens, is `Replayed` and forgets nothing. So too once the
/// application took the space off the forgotten list and the same grant's
/// welcome held it again.
#[tokio::test]
async fn a_space_held_again_after_the_notice_stays_held() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let mut two = Two::new(41, &clock).await;
    let (space, grant) = two.held_by_both().await;
    two.laptop
        .decline_held(space, &[PEER.to_owned()])
        .await
        .unwrap();
    two.sync().await;
    assert!(!two.phone.is_held(&space).await);

    // The application takes the space off the forgotten list, and the
    // same grant's welcome holds it again, in the same second.
    assert!(two.phone.unforget(&space).await.unwrap());
    two.hold(&two.phone, space, grant).await;
    assert!(two.phone.is_held(&space).await);
    let taken = records(&two.phone).await[0].1.since;
    assert!(hold_since(&two.phone, &space).await > taken);

    two.reopen_phone(WelcomePolicy::HoldUnrequested).await;
    assert!(two.phone.is_held(&space).await, "kept across the restart");
    two.sync().await;
    assert!(two.phone.is_held(&space).await, "replayed");
    assert_eq!(records(&two.phone).await.len(), 1);

    // A new grant of the phone's own device: held again, and kept so.
    let (other, other_grant) = two.held_by_both().await;
    two.laptop
        .decline_held(other, &[PEER.to_owned()])
        .await
        .unwrap();
    two.sync().await;
    assert!(!two.phone.is_held(&other).await);
    two.stranger
        .grant_device(
            other,
            two.phone.public_keys().clone(),
            Level::Read,
            HistoryMode::WithHistory,
            Via::Link,
        )
        .await
        .unwrap();
    let new = two
        .stranger
        .read(&other, |replica| {
            replica
                .roster()
                .state(&frasil_space::MemberRef::device(two.phone.device_id()))
                .map(|s| s.seniority.grant)
        })
        .await
        .unwrap()
        .expect("granted");
    assert_ne!(new, other_grant);
    two.hold(&two.phone, other, new).await;
    assert!(two.phone.is_held(&other).await, "a new grant is held");
    two.reopen_phone(WelcomePolicy::HoldUnrequested).await;
    assert!(two.phone.is_held(&other).await);
}

/// A notice the phone refuses changes nothing: signed by a device off the
/// person's list, with a signature that does not verify, for another
/// person, malformed, or past its `expires_at`. Nothing is kept of it.
#[tokio::test]
async fn a_refused_notice_changes_nothing() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let two = Two::new(51, &clock).await;
    let (space, grant) = two.held_by_both().await;
    let notice = DeclineNotice {
        space: space.0,
        grants: vec![grant],
        senior: grant,
        notice: [7; 16],
        person: two.person,
        device: two.laptop.device_id(),
        expires_at: NOW + NOTICE_LIFETIME,
    };
    let stranger = DeclineNotice {
        device: two.stranger.device_id(),
        ..notice.clone()
    }
    .sign(two.stranger.signer());
    let forged = {
        let mut other = notice.clone();
        other.notice = [8; 16];
        let signed = notice.sign(two.laptop.signer());
        let map = frasil_base::cbor::decode(&signed).unwrap();
        let mut map = map.as_map().unwrap().clone();
        map.insert(1, other.encode().as_slice().into());
        frasil_base::cbor::Value::Map(map).encode()
    };
    let other_person = DeclineNotice {
        person: [9; 32],
        ..notice.clone()
    }
    .sign(two.laptop.signer());
    let expired = DeclineNotice {
        expires_at: NOW - 1,
        ..notice.clone()
    }
    .sign(two.laptop.signer());
    let mut news = two.phone.subscribe_welcomes();
    for content in [stranger, forged, other_person, vec![0xa0], expired] {
        two.laptop
            .write_system(two.personal, WELCOME_DECLINED, content)
            .await
            .unwrap();
    }
    two.sync().await;
    assert!(two.phone.is_held(&space).await);
    assert!(records(&two.phone).await.is_empty());
    assert!(told(&mut news).is_empty());

    // The same notice, as the laptop signs it, is taken.
    two.laptop
        .write_system(
            two.personal,
            WELCOME_DECLINED,
            notice.sign(two.laptop.signer()),
        )
        .await
        .unwrap();
    two.sync().await;
    assert!(!two.phone.is_held(&space).await);
    assert_eq!(told(&mut news), [WelcomeNews::DeclinedElsewhere(space)]);
}

/// A space held in memory only writes no notice: its ID would be put at
/// rest in the personal space.
#[cfg(feature = "ext-guests")]
#[tokio::test]
async fn a_space_held_in_memory_only_sends_nothing() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let two = Two::new(121, &clock).await;
    let (space, _) = two.held_by_both().await;
    two.laptop
        .lock()
        .await
        .vault
        .keep_in_memory(&space.0)
        .await
        .unwrap();
    assert!(two.laptop.lock().await.vault.is_memory_only(&space.0));
    two.laptop
        .decline_held(space, &[PEER.to_owned()])
        .await
        .unwrap();
    assert!(!two.laptop.is_held(&space).await);
    assert!(two.notices_written().await.is_empty());
}

/// A decline that names only the device member writes no notice, nor does
/// one by a person with no other device: neither reaches another device.
#[tokio::test]
async fn a_decline_no_other_device_shares_sends_nothing() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let two = Two::new(61, &clock).await;
    let space = two.stranger.create_space().await.unwrap();
    let grant = two
        .stranger
        .grant_device(
            space,
            two.laptop.public_keys().clone(),
            Level::Write,
            HistoryMode::WithHistory,
            Via::Link,
        )
        .await
        .unwrap();
    two.hold(&two.laptop, space, grant).await;
    assert!(two.laptop.is_held(&space).await);
    two.laptop
        .decline_held(space, &[PEER.to_owned()])
        .await
        .unwrap();
    assert!(two.notices_written().await.is_empty(), "device only");

    // A person of one device.
    let stranger = device(65, &clock, WelcomePolicy::FollowAll).await;
    let alone = device(66, &clock, WelcomePolicy::HoldUnrequested).await;
    let person = alone.make_person(&[66; 32]).await.unwrap().person;
    stranger
        .receive_list(alone.list_events(&person).await)
        .await
        .unwrap();
    let space = stranger.create_space().await.unwrap();
    let grant = stranger
        .grant_person(
            space,
            person,
            Level::Write,
            HistoryMode::WithHistory,
            Via::Link,
        )
        .await
        .unwrap();
    alone.follow(space).await;
    alone
        .ingest(space, stranger.events(&space).await)
        .await
        .unwrap();
    let taken = alone.check_followed(space).await;
    let _ = alone
        .settle_received_held(&welcome(space, grant, &stranger), &taken, Ok(()))
        .await;
    assert!(alone.is_held(&space).await);
    alone.decline_held(space, &[PEER.to_owned()]).await.unwrap();
    let personal = alone.personal_space().await.unwrap();
    let written = alone
        .read(&personal, |replica| {
            replica.system_contents(WELCOME_DECLINED)
        })
        .await
        .unwrap();
    assert!(written.is_empty(), "no other device");
}

/// A restart between the notice's commit and the forget: the phone opens
/// with a `notice` record saying taking it forgot a space the phone still
/// holds, held no later than the record was taken, and forgets it; a
/// space held later than its record stays held, and so does one whose
/// record says taking it did nothing. A restart before the phone syncs
/// loses nothing: the notice is taken once it does, and once only.
#[tokio::test]
async fn a_restart_finishes_a_forget_its_record_says_was_cut_short() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let mut two = Two::new(71, &clock).await;
    clock.advance(10);
    let (cut, cut_grant) = two.held_by_both().await;
    let (later, later_grant) = two.held_by_both().await;
    let (idle, idle_grant) = two.held_by_both().await;
    let at = hold_since(&two.phone, &cut).await;
    {
        let mut state = two.phone.lock().await;
        let mut batch = crate::at_rest::Batch::default();
        for (id, space, grant, since, did) in [
            ([1; 16], cut, cut_grant, at, Some(NoticeDid::Forgot)),
            (
                [2; 16],
                later,
                later_grant,
                hold_since_in(&state, &later) - 1,
                Some(NoticeDid::Forgot),
            ),
            (
                [3; 16],
                idle,
                idle_grant,
                hold_since_in(&state, &idle),
                None,
            ),
        ] {
            state
                .vault
                .put_device(
                    &mut batch,
                    Table::Notice,
                    &id,
                    &TableValue::Notice(NoticeRecord {
                        space: space.0,
                        grants: vec![grant.0],
                        since,
                        expires_at: NOW + NOTICE_LIFETIME,
                        did,
                    }),
                )
                .unwrap();
        }
        state.vault.commit(batch).await.unwrap();
    }
    two.reopen_phone(WelcomePolicy::HoldUnrequested).await;
    assert!(!two.phone.is_held(&cut).await, "the forget finished");
    assert!(two.phone.read(&cut, |_| ()).await.is_err());
    assert!(two.phone.is_held(&later).await, "held after its record");
    assert!(two.phone.is_held(&idle).await, "its notice did nothing");

    // The laptop declines while the phone is down.
    two.laptop
        .decline_held(later, &[PEER.to_owned()])
        .await
        .unwrap();
    two.reopen_phone(WelcomePolicy::HoldUnrequested).await;
    let mut news = two.phone.subscribe_welcomes();
    two.sync().await;
    assert!(!two.phone.is_held(&later).await);
    assert_eq!(told(&mut news), [WelcomeNews::DeclinedElsewhere(later)]);
    two.reopen_phone(WelcomePolicy::HoldUnrequested).await;
    let mut news = two.phone.subscribe_welcomes();
    two.sync().await;
    assert!(told(&mut news).is_empty(), "once");
    assert_eq!(records(&two.phone).await.len(), 4);
}

/// A notice that did nothing forgets nothing later: the phone holds a space
/// under the person's grant and a grant of its own device, the notice names
/// the person's, and the phone keeps a record of it that says it did
/// nothing; once the device grant is removed, the space reaches the phone
/// by the named grant alone, and stays held across a restart.
#[tokio::test]
async fn a_notice_that_did_nothing_forgets_nothing_at_a_restart() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let mut two = Two::new(131, &clock).await;
    let (space, grant) = two.grant_person().await;
    two.stranger
        .grant_device(
            space,
            two.phone.public_keys().clone(),
            Level::Read,
            HistoryMode::WithHistory,
            Via::Link,
        )
        .await
        .unwrap();
    two.hold(&two.laptop, space, grant).await;
    two.hold(&two.phone, space, grant).await;
    two.laptop
        .decline_held(space, &[PEER.to_owned()])
        .await
        .unwrap();
    two.sync().await;
    assert!(two.phone.is_held(&space).await);
    let kept = records(&two.phone).await;
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].1.did, None, "it did nothing");

    two.stranger
        .remove(space, MemberRef::device(two.phone.device_id()))
        .await
        .unwrap();
    two.phone
        .ingest(space, two.stranger.events(&space).await)
        .await
        .unwrap();
    assert!(two.phone.is_held(&space).await);
    two.reopen_phone(WelcomePolicy::HoldUnrequested).await;
    assert!(two.phone.is_held(&space).await, "nothing forgot it");
}

/// A notice that names a grant of the phone's own device member, as a
/// compromised or revoked device of the person can read from a space it
/// shares, does nothing to a space held under it: alone, or beside the
/// person's grant. For a space the phone does not follow, the entry it
/// makes is marked: the welcome of that grant is followed, checked and
/// held, never refused before it is fetched.
#[tokio::test]
async fn a_notice_naming_the_devices_own_grant_does_nothing() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let two = Two::new(141, &clock).await;
    let device_grant = |space: EventId| {
        let phone = two.phone.device_id();
        let stranger = &two.stranger;
        async move {
            stranger
                .read(&space, |replica| {
                    replica
                        .roster()
                        .state(&MemberRef::device(phone))
                        .map(|s| s.seniority.grant)
                })
                .await
                .unwrap()
                .expect("granted")
        }
    };
    let grant_phone = |space: EventId| {
        let keys = two.phone.public_keys().clone();
        let stranger = &two.stranger;
        async move {
            stranger
                .grant_device(
                    space,
                    keys,
                    Level::Read,
                    HistoryMode::WithHistory,
                    Via::Link,
                )
                .await
                .unwrap();
        }
    };
    let forge = |space: EventId, grants: Vec<EventId>, senior: EventId, id: u8| DeclineNotice {
        space: space.0,
        grants,
        senior,
        notice: [id; 16],
        person: two.person,
        device: two.laptop.device_id(),
        expires_at: NOW + NOTICE_LIFETIME,
    };

    // Held under the device's own grant alone.
    let alone = two.stranger.create_space().await.unwrap();
    grant_phone(alone).await;
    let own = device_grant(alone).await;
    two.hold(&two.phone, alone, own).await;
    assert!(two.phone.is_held(&alone).await);
    // Held under the person's grant and the device's, both named.
    let (both, person_grant) = two.grant_person().await;
    grant_phone(both).await;
    let both_own = device_grant(both).await;
    two.hold(&two.phone, both, person_grant).await;
    assert!(two.phone.is_held(&both).await);
    // Not followed: granted to the device only.
    let unseen = two.stranger.create_space().await.unwrap();
    grant_phone(unseen).await;
    let unseen_own = device_grant(unseen).await;

    let mut news = two.phone.subscribe_welcomes();
    let mut named = vec![both_own, person_grant];
    named.sort();
    for notice in [
        forge(alone, vec![own], own, 1),
        forge(both, named, person_grant, 2),
        forge(unseen, vec![unseen_own], unseen_own, 3),
    ] {
        two.laptop
            .write_system(
                two.personal,
                WELCOME_DECLINED,
                notice.sign(two.laptop.signer()),
            )
            .await
            .unwrap();
    }
    two.sync().await;
    assert!(two.phone.is_held(&alone).await, "its own grant");
    assert!(two.phone.is_held(&both).await, "its own grant beside");
    assert!(told(&mut news).is_empty());
    let mut dids: Vec<_> = records(&two.phone)
        .await
        .into_iter()
        .map(|(id, record)| (id[0], record.did))
        .collect();
    dids.sort_by_key(|(id, _)| *id);
    assert_eq!(dids, [(1, None), (2, None), (3, Some(NoticeDid::Listed))]);

    // The marked entry refuses nothing before its welcome is checked, and
    // the welcome of the device's own grant is held.
    assert_eq!(
        two.phone.forgotten_entry(&unseen).await,
        Some((vec![unseen_own], Vec::new()))
    );
    assert!(!two.phone.forgotten_knows(&unseen, &unseen_own).await);
    two.hold(&two.phone, unseen, unseen_own).await;
    assert!(
        two.phone.is_held(&unseen).await,
        "a grant of its own comes back"
    );
}

/// A notice whose signer the phone's list does not vouch for yet is kept
/// to read again, and taken at the next maintenance pass once the list
/// event that adds the signer arrives, with no restart.
#[tokio::test]
async fn a_notice_is_taken_once_its_signer_is_vouched_for() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let two = Two::new(151, &clock).await;
    let (space, grant) = two.held_by_both().await;
    let tablet = device(154, &clock, WelcomePolicy::HoldUnrequested).await;
    let notice = DeclineNotice {
        space: space.0,
        grants: vec![grant],
        senior: grant,
        notice: [5; 16],
        person: two.person,
        device: tablet.device_id(),
        expires_at: NOW + NOTICE_LIFETIME,
    };
    two.laptop
        .write_system(two.personal, WELCOME_DECLINED, notice.sign(tablet.signer()))
        .await
        .unwrap();
    two.sync().await;
    assert!(two.phone.is_held(&space).await, "not vouched for yet");
    assert!(records(&two.phone).await.is_empty());

    let (keys, proof) = tablet.list_keys(&two.person, &two.laptop.device_id());
    two.laptop.add_device(keys, proof).await.unwrap();
    two.phone
        .receive_list(two.laptop.list_events(&two.person).await)
        .await
        .unwrap();
    two.phone.take_notices_again().await.unwrap();
    assert!(!two.phone.is_held(&space).await, "taken");
    assert_eq!(records(&two.phone).await.len(), 1);
}

/// With no wall clock, a device writes no notice, and one that receives a
/// notice keeps it to read again, taking it once its wall clock is known.
#[tokio::test]
async fn a_notice_waits_for_a_wall_clock() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let two = Two::new(161, &clock).await;
    let (unsent, _) = two.held_by_both().await;
    clock.set_wall(None);
    two.laptop
        .decline_held(unsent, &[PEER.to_owned()])
        .await
        .unwrap();
    assert!(!two.laptop.is_held(&unsent).await, "declined");
    assert!(two.notices_written().await.is_empty(), "no wall clock");

    clock.set_wall(Some(NOW));
    let (space, _) = two.held_by_both().await;
    two.laptop
        .decline_held(space, &[PEER.to_owned()])
        .await
        .unwrap();
    clock.set_wall(None);
    two.sync().await;
    assert!(
        two.phone.is_held(&space).await,
        "no wall clock to check it by"
    );
    assert!(records(&two.phone).await.is_empty());
    clock.set_wall(Some(NOW + 5));
    two.phone.take_notices_again().await.unwrap();
    assert!(!two.phone.is_held(&space).await, "taken");
}

/// An `expires_at` at most `welcome_retention` and 60 seconds past the
/// phone's wall clock is taken; one a second further, as a laptop whose
/// clock runs ahead writes, is refused and read again, and taken once the
/// phone's clock catches up.
#[tokio::test]
async fn a_notice_from_a_clock_ahead_waits_for_the_skew() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let two = Two::new(171, &clock).await;
    let (on_bound, on_grant) = two.held_by_both().await;
    let (ahead, ahead_grant) = two.held_by_both().await;
    for (space, grant, id, expires_at) in [
        (on_bound, on_grant, 1, NOW + NOTICE_LIFETIME + NOTICE_SKEW),
        (
            ahead,
            ahead_grant,
            2,
            NOW + NOTICE_LIFETIME + NOTICE_SKEW + 1,
        ),
    ] {
        let notice = DeclineNotice {
            space: space.0,
            grants: vec![grant],
            senior: grant,
            notice: [id; 16],
            person: two.person,
            device: two.laptop.device_id(),
            expires_at,
        };
        two.laptop
            .write_system(
                two.personal,
                WELCOME_DECLINED,
                notice.sign(two.laptop.signer()),
            )
            .await
            .unwrap();
    }
    two.sync().await;
    assert!(!two.phone.is_held(&on_bound).await, "within the skew");
    assert!(two.phone.is_held(&ahead).await, "a second past it");
    two.phone.take_notices_again().await.unwrap();
    assert!(two.phone.is_held(&ahead).await, "still ahead");
    clock.advance(1);
    two.phone.take_notices_again().await.unwrap();
    assert!(!two.phone.is_held(&ahead).await, "the clock caught up");
}

/// A record goes only once the wall clock is past its `expires_at` and the
/// timeline has counted `welcome_retention` and 60 seconds since it was
/// taken: a wall clock set far ahead while the phone runs deletes nothing,
/// so the notice is `Replayed` once the clock is back.
#[tokio::test]
async fn a_wall_clock_set_ahead_while_running_deletes_no_record() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let mut two = Two::new(181, &clock).await;
    let (first, first_grant) = two.held_by_both().await;
    two.laptop
        .decline_held(first, &[PEER.to_owned()])
        .await
        .unwrap();
    two.sync().await;
    assert!(!two.phone.is_held(&first).await);
    let first_record = records(&two.phone).await[0].0;

    // Far ahead, while running: another notice is taken, and the first
    // record stays.
    clock.set_wall(Some(NOW + 3 * NOTICE_LIFETIME));
    let (second, _) = two.held_by_both().await;
    two.laptop
        .decline_held(second, &[PEER.to_owned()])
        .await
        .unwrap();
    two.sync().await;
    assert!(!two.phone.is_held(&second).await);
    let kept: Vec<[u8; 16]> = records(&two.phone)
        .await
        .into_iter()
        .map(|(id, _)| id)
        .collect();
    assert!(kept.contains(&first_record), "not spent: {kept:?}");
    assert_eq!(kept.len(), 2);

    // Back to the right time: the application takes the first space back
    // and it is held again; read again as the phone reopens, the first
    // notice is replayed, never taken again.
    clock.set_wall(Some(NOW + 10));
    assert!(two.phone.unforget(&first).await.unwrap());
    two.hold(&two.phone, first, first_grant).await;
    assert!(two.phone.is_held(&first).await);
    two.reopen_phone(WelcomePolicy::HoldUnrequested).await;
    assert!(two.phone.is_held(&first).await, "replayed");
    assert_eq!(records(&two.phone).await.len(), 2);
}

fn hold_since_in(state: &crate::device::State, space: &EventId) -> u64 {
    state.holding.space(space).expect("held").since
}

/// A notice is taken until its `expires_at`: past it, it is `Expired`,
/// and its record goes once spent. With 4,096 records kept that are not
/// spent, no notice is taken, and none is verified; once they are spent,
/// the notice is taken at the next maintenance pass, with no restart.
#[tokio::test]
async fn notices_are_bounded_in_time_and_number() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let mut two = Two::new(81, &clock).await;
    // Past `welcome_retention` and the skew on the phone's timeline, so
    // that records taken at `T` 0 are spent once their `expires_at` passes.
    clock.advance(NOTICE_LIFETIME + NOTICE_SKEW + 1);
    let wall = NOW + NOTICE_LIFETIME + NOTICE_SKEW + 1;
    let (space, grant) = two.held_by_both().await;
    {
        let mut state = two.phone.lock().await;
        let mut batch = crate::at_rest::Batch::default();
        for n in 0..MAX_NOTICES {
            let mut id = [0; 16];
            id[..8].copy_from_slice(&(n as u64).to_be_bytes());
            id[15] = 0xff;
            state
                .vault
                .put_device(
                    &mut batch,
                    Table::Notice,
                    &id,
                    &TableValue::Notice(NoticeRecord {
                        space: [3; 32],
                        grants: vec![[4; 32]],
                        since: 0,
                        expires_at: wall + 60,
                        did: None,
                    }),
                )
                .unwrap();
        }
        state.vault.commit(batch).await.unwrap();
    }
    two.reopen_phone(WelcomePolicy::HoldUnrequested).await;
    two.laptop
        .decline_held(space, &[PEER.to_owned()])
        .await
        .unwrap();
    two.sync().await;
    assert!(two.phone.is_held(&space).await, "full");
    assert_eq!(records(&two.phone).await.len(), MAX_NOTICES);
    two.phone.take_notices_again().await.unwrap();
    assert!(two.phone.is_held(&space).await, "still full");

    clock.advance(61);
    two.phone.take_notices_again().await.unwrap();
    assert!(
        !two.phone.is_held(&space).await,
        "taken once they are spent"
    );
    let kept = records(&two.phone).await;
    assert_eq!(kept.len(), 1, "the spent records went");
    assert_eq!(kept[0].1.grants, vec![grant.0]);

    // A notice past its `expires_at` is not taken.
    let (other, _) = two.held_by_both().await;
    two.laptop
        .decline_held(other, &[PEER.to_owned()])
        .await
        .unwrap();
    clock.advance(NOTICE_LIFETIME + NOTICE_SKEW + 1);
    two.sync().await;
    assert!(two.phone.is_held(&other).await, "expired");
    two.reopen_phone(WelcomePolicy::HoldUnrequested).await;
    assert!(records(&two.phone).await.is_empty(), "spent");
}

/// A phone that follows every welcome keeps the space, which the notice
/// leaves as it is; nor does it list a space it does not follow, whose
/// welcome it then keeps.
#[tokio::test]
async fn a_device_that_follows_every_welcome_keeps_its_space() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let two = Two::with_policy(91, &clock, WelcomePolicy::FollowAll).await;
    let (space, grant) = two.grant_person().await;
    two.hold(&two.laptop, space, grant).await;
    two.hold(&two.phone, space, grant).await;
    let (unseen, unseen_grant) = two.grant_person().await;
    two.hold(&two.laptop, unseen, unseen_grant).await;
    assert!(!two.phone.is_held(&space).await);
    assert!(two.phone.spaces().await.contains(&space));
    for space in [space, unseen] {
        two.laptop
            .decline_held(space, &[PEER.to_owned()])
            .await
            .unwrap();
    }

    two.sync().await;
    assert!(two.phone.spaces().await.contains(&space));
    assert!(two.phone.forgotten_entry(&unseen).await.is_none());
    two.hold(&two.phone, unseen, unseen_grant).await;
    assert!(two.phone.spaces().await.contains(&unseen));
    assert_eq!(records(&two.phone).await.len(), 2);
}

/// Both devices decline: the phone, which holds the space no more, takes
/// the laptop's notice and changes nothing; its own decline stands.
#[tokio::test]
async fn both_devices_decline() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let two = Two::new(101, &clock).await;
    let (space, grant) = two.held_by_both().await;
    two.phone
        .decline_held(space, &[PEER.to_owned()])
        .await
        .unwrap();
    two.laptop
        .decline_held(space, &[PEER.to_owned()])
        .await
        .unwrap();
    let mut news = two.phone.subscribe_welcomes();
    let before = two.phone.forgotten_entry(&space).await;
    two.sync().await;
    assert!(told(&mut news).is_empty());
    assert_eq!(two.phone.forgotten_entry(&space).await, before);
    assert!(before.unwrap().0.contains(&grant));
    assert_eq!(two.phone.declines().await.len(), 1, "its own");
    assert_eq!(records(&two.phone).await.len(), 1);
}

/// The declining device takes the space up again: its notice is not
/// withdrawn, and the phone, which forgot the space, keeps it on its
/// forgotten list.
#[tokio::test]
async fn the_decliner_taking_the_space_up_undoes_nothing() {
    let clock = Arc::new(ManualClock::new(0, Some(NOW)));
    let two = Two::new(111, &clock).await;
    let (space, grant) = two.held_by_both().await;
    two.laptop
        .decline_held(space, &[PEER.to_owned()])
        .await
        .unwrap();
    two.sync().await;
    assert!(!two.phone.is_held(&space).await);
    two.laptop.unforget(&space).await.unwrap();
    two.hold(&two.laptop, space, grant).await;
    two.laptop.accept_held(&space).await.unwrap();
    two.sync().await;
    assert!(two.phone.forgotten_knows(&space, &grant).await);
    assert!(!two.phone.is_held(&space).await);
    assert_eq!(two.notices_written().await.len(), 1);
}
