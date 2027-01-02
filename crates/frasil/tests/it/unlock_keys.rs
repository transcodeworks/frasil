//! A wrong unlock key. Opening a device with one fails with the class
//! `Decrypt`, as damaged sealed keys do: the cipher that seals them does not
//! tell the two apart. A device that is open holds the sealed keys it opened,
//! so each call that seals its keys again under a key it is given refuses
//! another key with `Error::WrongUnlockKey`, whatever the store, and changes
//! nothing.
#![cfg(all(feature = "sqlite", feature = "server"))]

use crate::support::provider::temp_dir;
use frasil::{
    BoxFuture, Device, Error, KeepKeys, Options, Passkey, PasskeyAssertion, PasskeyFuture,
    PrfOutput, Storage,
};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

const KEY: [u8; 32] = [1; 32];
const OTHER: [u8; 32] = [2; 32];

/// The name of the sealed keys in a directory store.
const KEYS_FILE: &str = "device-keys";

#[tokio::test]
async fn a_device_opened_with_another_key_or_damaged_keys_fails_as_decrypt() {
    let dir = temp_dir("unlock-keys-open");
    Device::open(Storage::Directory(dir.clone()), &KEY)
        .await
        .unwrap()
        .close()
        .await
        .unwrap();

    let other = Device::open(Storage::Directory(dir.clone()), &OTHER).await;
    assert!(matches!(other, Err(Error::Class("Decrypt"))), "{other:?}");

    // The last byte of the sealed keys is their tag's.
    let keys = dir.join(KEYS_FILE);
    let mut sealed = std::fs::read(&keys).unwrap();
    let last = sealed.len() - 1;
    sealed[last] ^= 1;
    std::fs::write(&keys, &sealed).unwrap();
    let damaged = Device::open(Storage::Directory(dir), &KEY).await;
    assert!(
        matches!(damaged, Err(Error::Class("Decrypt"))),
        "{damaged:?}"
    );
}

#[tokio::test]
async fn make_person_refuses_another_key_and_changes_nothing() {
    let device = Device::open(Storage::Memory, &KEY).await.unwrap();
    let refused = device.make_person(&OTHER).await;
    assert_eq!(refused, Err(Error::WrongUnlockKey));
    assert_eq!(device.person().await, None);
    let person = device.make_person(&KEY).await.unwrap();
    assert_eq!(device.person().await, Some(person));
}

#[tokio::test]
async fn a_directory_store_keeps_keys_that_open_after_another_key_was_refused() {
    let dir = temp_dir("unlock-keys-directory");
    let device = Device::open(Storage::Directory(dir.clone()), &KEY)
        .await
        .unwrap();
    assert_eq!(device.make_person(&OTHER).await, Err(Error::WrongUnlockKey));
    let person = device.make_person(&KEY).await.unwrap();
    device.close().await.unwrap();

    let again = Device::open(Storage::Directory(dir), &KEY).await.unwrap();
    assert_eq!(again.person().await, Some(person));
}

#[tokio::test]
async fn joining_and_recovering_refuse_another_key_before_anything_else() {
    let person = Device::open(Storage::Memory, &KEY).await.unwrap();
    let id = person.make_person(&KEY).await.unwrap();
    let sheet = person.create_recovery_sheet().await.unwrap();

    let device = Device::open(Storage::Memory, &KEY).await.unwrap();
    // No peer answers at this URL: the key is refused before it is dialled.
    let joined = device
        .join_person_via_peer("https://peer.invalid", id, "phone", &OTHER, |_, _| async {
            true
        })
        .await;
    assert!(
        matches!(joined, Err(Error::WrongUnlockKey)),
        "{:?}",
        joined.err()
    );
    let recovered = device
        .recover_from_sheet(&OTHER, sheet, "https://peer.invalid")
        .await;
    assert_eq!(recovered, Err(Error::WrongUnlockKey));
    assert_eq!(device.person().await, None);
}

/// Where an application's store keeps the sealed keys, for a test to read.
#[derive(Default)]
struct Kept(Mutex<Vec<Vec<u8>>>);

impl KeepKeys for Kept {
    fn keep<'a>(&'a self, sealed: &'a [u8]) -> BoxFuture<'a, frasil::Result<()>> {
        self.0.lock().unwrap().push(sealed.to_vec());
        Box::pin(async { Ok(()) })
    }
}

#[tokio::test]
async fn a_store_of_the_applications_is_given_no_keys_sealed_under_another_key() {
    let kept = Arc::new(Kept::default());
    let options = Options::new().keep_keys(kept.clone());
    let device = Device::open_with(Storage::Memory, &KEY, options)
        .await
        .unwrap();
    let before = kept.0.lock().unwrap().len();
    assert_eq!(device.make_person(&OTHER).await, Err(Error::WrongUnlockKey));
    assert_eq!(kept.0.lock().unwrap().len(), before);

    let person = device.make_person(&KEY).await.unwrap();
    let sealed = kept.0.lock().unwrap().last().cloned().unwrap();
    frasil_store::open_device_keys(
        &sealed,
        frasil_store::KeyKind::UnlockKey,
        &KEY,
        person.as_bytes(),
        None,
    )
    .unwrap();
}

#[cfg(feature = "iroh")]
#[tokio::test]
async fn joining_nearby_refuses_another_key_before_it_reads_the_invitation() {
    let person = Device::open(Storage::Memory, &KEY).await.unwrap();
    let id = person.make_person(&KEY).await.unwrap();

    let device = Device::open(Storage::Memory, &KEY).await.unwrap();
    let text = "no device invitation";
    let joined = device
        .join_person(text, id, "phone", &OTHER, |_, _| async { true })
        .await;
    assert!(
        matches!(joined, Err(Error::WrongUnlockKey)),
        "{:?}",
        joined.err()
    );
    // With the device's key the call goes on, to the text.
    let joined = device
        .join_person(text, id, "phone", &KEY, |_, _| async { true })
        .await;
    assert!(
        matches!(joined, Err(Error::Invalid(_))),
        "{:?}",
        joined.err()
    );
    assert_eq!(device.person().await, None);
}

/// A passkey that records whether it was asked for an assertion, and gives
/// one of no person.
#[derive(Default)]
struct Asked(AtomicBool);

impl Passkey for Asked {
    fn register<'a>(
        &'a self,
        _user_handle: &'a [u8; 64],
        _prf_input: &'a [u8; 32],
    ) -> PasskeyFuture<'a, Option<PrfOutput>> {
        Box::pin(async { Ok(None) })
    }

    fn assert<'a>(&'a self, _prf_input: &'a [u8; 32]) -> PasskeyFuture<'a, PasskeyAssertion> {
        self.0.store(true, Ordering::SeqCst);
        Box::pin(async {
            Ok(PasskeyAssertion {
                user_handle: Vec::new(),
                prf_output: None,
            })
        })
    }
}

#[tokio::test]
async fn recovering_from_a_passkey_refuses_another_key_before_it_asks_the_passkey() {
    let device = Device::open(Storage::Memory, &KEY).await.unwrap();
    let passkey = Asked::default();
    let recovered = device
        .recover_from_passkey(&OTHER, &passkey, "https://peer.invalid")
        .await;
    assert_eq!(recovered, Err(Error::WrongUnlockKey));
    assert!(!passkey.0.load(Ordering::SeqCst));

    // With the device's key the call goes on, to the passkey.
    let recovered = device
        .recover_from_passkey(&KEY, &passkey, "https://peer.invalid")
        .await;
    assert!(recovered.is_err_and(|error| error != Error::WrongUnlockKey));
    assert!(passkey.0.load(Ordering::SeqCst));
    assert_eq!(device.person().await, None);
}
