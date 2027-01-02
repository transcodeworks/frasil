//! The devices of a person and what can bring it back, as its signed
//! device list says (identity.md, "Kinds of list member", "The state of a
//! list at a place"): `Device::devices` and `Device::recovery` follow the
//! list through adds and revocations, of devices, recovery keys and
//! passkey members, on the device that signs them and on another device of
//! the person, and `Event::DevicesChanged` tells each change.

use crate::{Device, Event, Events, MemberId, Options, Recovery, Storage};
use frasil_crypto::device::DeviceId;
use frasil_identity::Kind;
use frasil_identity::body::ListBody;
use std::time::Duration;

async fn device(key: u8) -> Device {
    Device::open_with(Storage::Memory, &[key; 32], Options::new())
        .await
        .expect("a device")
}

/// Adds `new` to `by`'s person, and has `new` take the person.
async fn add(by: &Device, new: &Device, key: u8) {
    let person = by.engine().person().await.expect("a person");
    let (keys, proof) = new.engine().list_keys(&person, &by.engine().device_id());
    by.engine().add_device(keys, proof).await.unwrap();
    new.engine()
        .adopt_person(person, by.engine().list_events(&person).await, &[key; 32])
        .await
        .unwrap();
}

/// The list member of `kind` on `device`'s person's list, of those not
/// revoked: the one there is.
async fn listed(device: &Device, kind: Kind) -> DeviceId {
    let members: Vec<_> = device
        .engine()
        .own_list_members()
        .await
        .into_iter()
        .filter(|member| member.kind == kind && member.active)
        .collect();
    assert_eq!(members.len(), 1, "{kind:?}");
    members[0].device
}

/// Signs a `revoke` of `member`, of `kind`, on `device`'s person's list, as
/// no call of the small API does for a recovery key or a passkey member.
async fn revoke(device: &Device, kind: Kind, member: DeviceId) {
    let engine = device.engine();
    let person = engine.person().await.expect("a person");
    let mut state = engine.lock().await;
    let signed = state
        .lists
        .get(&person)
        .expect("the person's list")
        .sign(&ListBody::revoke(kind, member), engine.signer());
    engine.keep_lists(&mut state, vec![signed]).await.unwrap();
}

/// Whether a `DevicesChanged` comes within a second, whatever comes
/// before it.
async fn told(events: &mut Events) -> bool {
    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            match events.next().await {
                Some(Event::DevicesChanged) => return true,
                Some(_) => {}
                None => return false,
            }
        }
    })
    .await
    .unwrap_or(false)
}

/// The devices as `(id, this device, active, added by)`.
async fn rows(device: &Device) -> Vec<(MemberId, bool, bool, Option<MemberId>)> {
    device
        .devices()
        .await
        .into_iter()
        .map(|d| (d.id, d.this_device, d.active, d.added_by))
        .collect()
}

#[tokio::test]
async fn the_devices_and_recovery_follow_the_list() {
    let laptop = device(1).await;
    assert!(laptop.devices().await.is_empty(), "no person, no devices");
    assert_eq!(laptop.recovery().await, Recovery::default());
    laptop.make_person(&[1; 32]).await.unwrap();
    assert_eq!(rows(&laptop).await, [(laptop.id(), true, true, None)]);
    assert!(!laptop.recovery().await.exists());

    let mut events = laptop.events();
    let phone = device(2).await;
    let tablet = device(3).await;
    add(&laptop, &phone, 2).await;
    assert!(told(&mut events).await, "an added device is told");
    add(&laptop, &tablet, 3).await;
    assert!(told(&mut events).await);
    let by = Some(laptop.id());
    assert_eq!(
        rows(&laptop).await,
        [
            (laptop.id(), true, true, None),
            (phone.id(), false, true, by),
            (tablet.id(), false, true, by),
        ]
    );

    // A recovery sheet and a passkey are on the list, and are no devices.
    laptop.create_recovery_sheet().await.unwrap();
    assert!(told(&mut events).await, "a sheet is told");
    let recovery = laptop.recovery().await;
    assert_eq!(
        (recovery.sheets, recovery.passkeys, recovery.agents),
        (1, 0, 0)
    );
    assert!(recovery.exists());
    laptop
        .engine()
        .add_passkey_member(&[7; 32], &[7; 32])
        .await
        .unwrap();
    assert!(told(&mut events).await, "a passkey is told");
    let recovery = laptop.recovery().await;
    assert_eq!((recovery.sheets, recovery.passkeys), (1, 1));
    assert_eq!(laptop.devices().await.len(), 3);

    // Revoked, each stops counting.
    let sheet = listed(&laptop, Kind::RecoveryKey).await;
    revoke(&laptop, Kind::RecoveryKey, sheet).await;
    assert!(told(&mut events).await, "a revoked sheet is told");
    assert_eq!(laptop.recovery().await.sheets, 0);
    assert!(laptop.recovery().await.exists(), "the passkey is left");
    let passkey = listed(&laptop, Kind::PasskeyMember).await;
    revoke(&laptop, Kind::PasskeyMember, passkey).await;
    assert!(told(&mut events).await);
    assert!(!laptop.recovery().await.exists());
    assert_eq!(laptop.devices().await.len(), 3);

    // A revoked device stays on the list, in its place, as revoked. It is
    // revoked last: a space that grants the person then owes a rotation
    // before this device writes there again.
    laptop.remove_device(tablet.id()).await.unwrap();
    assert!(told(&mut events).await, "a revoked device is told");
    assert_eq!(
        rows(&laptop).await,
        [
            (laptop.id(), true, true, None),
            (phone.id(), false, true, by),
            (tablet.id(), false, false, by),
        ]
    );
}

#[tokio::test]
async fn a_device_that_joined_sees_the_list_the_first_one_sees() {
    let laptop = device(1).await;
    let person = laptop.make_person(&[1; 32]).await.unwrap();
    laptop.create_recovery_sheet().await.unwrap();
    let phone = device(2).await;
    let mut taking = phone.events();
    add(&laptop, &phone, 2).await;
    assert_eq!(phone.person().await, Some(person));
    assert!(!told(&mut taking).await, "taking the person tells nothing");

    let ids = |rows: Vec<(MemberId, bool, bool, Option<MemberId>)>| {
        rows.into_iter()
            .map(|(id, _, active, by)| (id, active, by))
            .collect::<Vec<_>>()
    };
    assert_eq!(ids(rows(&phone).await), ids(rows(&laptop).await));
    assert_eq!(
        phone
            .devices()
            .await
            .iter()
            .filter(|d| d.this_device)
            .map(|d| d.id)
            .collect::<Vec<_>>(),
        [phone.id()]
    );
    assert_eq!(phone.recovery().await, laptop.recovery().await);
    assert_eq!(phone.recovery().await.sheets, 1);

    // The first device's passkey shows on the phone once its list event
    // arrives.
    let mut events = phone.events();
    laptop
        .engine()
        .add_passkey_member(&[7; 32], &[7; 32])
        .await
        .unwrap();
    assert_eq!(phone.recovery().await.passkeys, 0);
    let bytes = *person.as_bytes();
    phone
        .engine()
        .receive_list(laptop.engine().list_events(&bytes).await)
        .await
        .unwrap();
    assert!(told(&mut events).await, "the arrival is told");
    assert_eq!(phone.recovery().await, laptop.recovery().await);
    assert_eq!(phone.recovery().await.passkeys, 1);

    // The same events again change nothing, and tell nothing.
    phone
        .engine()
        .receive_list(laptop.engine().list_events(&bytes).await)
        .await
        .unwrap();
    assert!(!told(&mut events).await);
}
