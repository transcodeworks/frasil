//! The decline notice (admission.md, 2.13 Wire formats, and 3.10 Welcomes,
//! "The person's other devices"): what a device that declines a held space
//! under a grant of its person tells the person's other devices, its format,
//! signing and checks, and what a taken notice does to the space.
//!
//! ```text
//! notice = CBOR {1: 1, 2: space ID (32),
//!                3: the person's grants in force (1 to 64 event IDs, strictly ascending),
//!                4: the person's most senior grant in force (32), one of key 3's,
//!                5: notice ID (16 random bytes), 6: person ID (32),
//!                7: the signing device's device ID (32), 8: expires_at (unsigned)}
//! signed = CBOR {1: notice (bytes),
//!                2: the device's scheme-2 signature over
//!                   "frasil/welcome-declined/v1" || field(notice) (3,373)}
//! ```
//!
//! A notice travels only as the content of a `frasil:welcome-declined` unit
//! in the system stream of the person's personal space. A device of the
//! person checks it, in order ("Taking"):
//!
//! ```text
//! 1. Both maps read, with the types, lengths and order of
//!    section 2.13, key 4 among key 3's; key 1 is 1.             else Malformed / UnsupportedVersion
//! 2. Key 6 is this device's person.                              else WrongPerson
//! 3. Key 7 is not this device: a notice of its own is skipped,
//!    and changes nothing.
//! 4. This device's person's merged list, as it holds it now,
//!    vouches for key 7: an active list member that is a device
//!    or a passkey member, has not forked, and is not waiting
//!    (identity.md, 3.5 What a list vouches for).                 else UntrustedSigner
//! 5. It holds key 7's keys, which hash to its device ID.         else NoHybridKey
//! 6. The signature verifies.                                     else BadSignature
//! 7. check_expiry(expires_at, its wall clock,
//!    welcome_retention, 60) (overview.md, 6.6).                  else Malformed / Expired
//! 8. It keeps no `notice` record of the notice ID.               else Replayed
//! ```
//!
//! [`notice_effect`] is what a taken notice does to its space, by the
//! device's own state of it.

use crate::lookup::{read_signed, record_verifies, sign_record};
use crate::{AdmissionClass, array_at, malformed, read_map};
use frasil_base::ErrorClass;
use frasil_base::cbor::{Map, Value};
use frasil_base::time::check_expiry;
use frasil_crypto::device::DeviceId;
use frasil_crypto::labels::WELCOME_DECLINED;
use frasil_crypto::schemes::Signer;
use frasil_events::EventId;
use frasil_identity::MergedList;

/// The decline notice's format version, key 1.
pub const NOTICE_VERSION: u64 = 1;

/// The most grants a decline notice names.
pub const MAX_NOTICE_GRANTS: usize = 64;

/// A notice ID's length, key 5.
pub const NOTICE_ID_BYTES: usize = 16;

/// A notice's lifetime, `welcome_retention`, 30 days: the bound
/// `check_expiry` puts on its `expires_at` (overview.md, "Every timer").
pub const NOTICE_LIFETIME: u64 = 2_592_000;

/// The skew `check_expiry` allows a notice's `expires_at`, in seconds.
pub const NOTICE_SKEW: u64 = 60;

/// The most `notice` records a device keeps; with this many whose
/// `expires_at` has not passed, it takes no notice.
pub const MAX_NOTICES: usize = 4_096;

/// A decline notice.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DeclineNotice {
    /// Key 2: the space declined.
    pub space: [u8; 32],
    /// Key 3: the person's grants in force that the decline's request for
    /// the person named, 1 to 64, strictly ascending.
    pub grants: Vec<EventId>,
    /// Key 4: the person's most senior grant in force, one of key 3's.
    pub senior: EventId,
    /// Key 5: the notice ID.
    pub notice: [u8; NOTICE_ID_BYTES],
    /// Key 6: the person.
    pub person: [u8; 32],
    /// Key 7: the signing device's device ID, the device that declined.
    pub device: DeviceId,
    /// Key 8: `expires_at`, a wall-clock instant in whole seconds.
    pub expires_at: u64,
}

/// What [`on_notice`] gives for a notice whose checks passed.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum NoticeOutcome {
    /// Steps 1 to 8 passed: the notice is taken.
    Taken(DeclineNotice),
    /// Step 3: the notice is this device's own, and changes nothing.
    Skipped,
}

impl DeclineNotice {
    /// The notice's bytes. The grants are written ascending, each once.
    pub fn encode(&self) -> Vec<u8> {
        let mut grants = self.grants.clone();
        grants.sort();
        grants.dedup();
        let mut map = Map::new();
        map.insert(1, Value::Unsigned(NOTICE_VERSION));
        map.insert(2, Value::from(self.space));
        map.insert(
            3,
            Value::Array(grants.iter().map(|g| Value::from(g.0)).collect()),
        );
        map.insert(4, Value::from(self.senior.0));
        map.insert(5, Value::from(self.notice));
        map.insert(6, Value::from(self.person));
        map.insert(7, Value::from(self.device.0));
        map.insert(8, Value::Unsigned(self.expires_at));
        Value::Map(map).encode()
    }

    /// The signed notice, by the declining device.
    pub fn sign(&self, signer: &Signer) -> Vec<u8> {
        sign_record(WELCOME_DECLINED, &self.encode(), signer)
    }

    /// Step 1 of a signed notice: both maps, without checking the
    /// signature. What it gives is only what a caller may use before the
    /// notice passes [`on_notice`].
    ///
    /// # Errors
    ///
    /// `Malformed`, then `UnsupportedVersion`, then `Malformed`.
    pub fn read(signed: &[u8]) -> Result<Self, AdmissionClass> {
        let (record, _) = read_signed(signed)?;
        Self::decode(&record)
    }

    fn decode(data: &[u8]) -> Result<Self, AdmissionClass> {
        let keys = [1, 2, 3, 4, 5, 6, 7, 8];
        let map = read_map(data, &keys, &keys)?;
        if map[&1] != Value::Unsigned(NOTICE_VERSION) {
            return Err(ErrorClass::UnsupportedVersion.into());
        }
        let items = map[&3].as_array()?;
        if items.is_empty() || items.len() > MAX_NOTICE_GRANTS {
            return Err(malformed());
        }
        let mut grants: Vec<EventId> = Vec::with_capacity(items.len());
        for item in items {
            let id = EventId(item.as_byte_array::<32>()?);
            if grants.last().is_some_and(|last| *last >= id) {
                return Err(malformed());
            }
            grants.push(id);
        }
        let senior = EventId(array_at(&map, 4)?);
        if !grants.contains(&senior) {
            return Err(malformed());
        }
        Ok(Self {
            space: array_at(&map, 2)?,
            grants,
            senior,
            notice: array_at(&map, 5)?,
            person: array_at(&map, 6)?,
            device: DeviceId(array_at(&map, 7)?),
            expires_at: map[&8].as_unsigned()?,
        })
    }
}

/// "The person's other devices", "Taking", steps 1 to 8, at the device `me`
/// of the person `person`, whose merged list as the device holds it now is
/// `list`, with its wall clock `now_wall` (`None` when it does not know it).
/// `taken(id)` says whether the device keeps a `notice` record of the
/// notice ID.
///
/// # Errors
///
/// The first step that fails: `Malformed`, `UnsupportedVersion`,
/// `WrongPerson`, `UntrustedSigner`, `NoHybridKey`, `BadSignature`,
/// `Malformed` or `Expired`, `Replayed`.
pub fn on_notice(
    signed: &[u8],
    me: &DeviceId,
    person: &[u8; 32],
    list: &MergedList,
    now_wall: Option<u64>,
    taken: impl FnOnce(&[u8; NOTICE_ID_BYTES]) -> bool,
) -> Result<NoticeOutcome, AdmissionClass> {
    let (record, signature) = read_signed(signed)?;
    let notice = DeclineNotice::decode(&record)?;
    if notice.person != *person {
        return Err(AdmissionClass::WrongPerson);
    }
    if notice.device == *me {
        return Ok(NoticeOutcome::Skipped);
    }
    if !list.signs_for_person(&notice.device) {
        return Err(AdmissionClass::UntrustedSigner);
    }
    let keys = list
        .keys(&notice.device)
        .filter(|keys| keys.device_id() == notice.device)
        .ok_or(ErrorClass::NoHybridKey)?;
    if !record_verifies(
        WELCOME_DECLINED,
        &record,
        &signature,
        &keys.identity,
        &keys.hybrid(),
    ) {
        return Err(ErrorClass::BadSignature.into());
    }
    check_expiry(notice.expires_at, now_wall, NOTICE_LIFETIME, NOTICE_SKEW)?;
    if taken(&notice.notice) {
        return Err(ErrorClass::Replayed.into());
    }
    Ok(NoticeOutcome::Taken(notice))
}

/// A space's entry on the forgotten list, as [`notice_effect`] and the
/// forgotten list's checks of a welcome take it (admission.md, 3.10
/// Welcomes, "The forgotten list").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    /// The grants it names.
    pub grants: Vec<EventId>,
    /// The events it remembers.
    pub welcomed: Vec<EventId>,
    /// Whether a decline notice made it, for a space the device did not
    /// hold, and no welcome has confirmed it since.
    pub noticed: bool,
}

impl Listed {
    /// Whether a welcome naming `event` fails step 5 before it is
    /// followed: the entry names the event, among its grants or the events
    /// it remembers, and is not one a notice made that no welcome has
    /// confirmed, whose welcome is always checked.
    pub fn fails_early(&self, event: &EventId) -> bool {
        !self.noticed && (self.grants.contains(event) || self.welcomed.contains(event))
    }

    /// Whether a welcome whose checks 1 to 4 passed rests on the entry, by
    /// the most senior grant in force of the device's own device member
    /// and of its person in the space's roster, `None` for a member it
    /// does not grant. An entry the device made itself counts when it
    /// names each; one a notice made, only when the roster grants the
    /// device member nothing and the person's grant is the entry's.
    pub fn rests(&self, device: Option<EventId>, person: Option<EventId>) -> bool {
        if self.noticed {
            return device.is_none() && person.is_some_and(|grant| self.grants.contains(&grant));
        }
        [device, person]
            .into_iter()
            .flatten()
            .all(|grant| self.grants.contains(&grant))
    }
}

/// The device's own state of a notice's space, as [`notice_effect`] takes
/// it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NoticeStanding {
    /// A space the device keeps as its own: accepted, followed by a route
    /// of its own or kept by a welcome.
    Kept,
    /// A space held for the application, by the device's own resolution
    /// of its roster.
    Held {
        /// Whether the roster grants the device's own device member a
        /// grant in force.
        device: bool,
        /// The grants in force of the device's person.
        person: Vec<EventId>,
    },
    /// Any other space: one the device does not follow, follows only to
    /// check a welcome, or has on its forgotten list.
    Other {
        /// Whether the device's policy holds welcomes.
        holds: bool,
        /// Whether the application expects the space.
        expected: bool,
        /// The space's forgotten entry, if it has one.
        entry: Option<Listed>,
    },
}

/// What a taken notice does to its space ("Taking").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NoticeEffect {
    /// Nothing.
    Nothing,
    /// The device forgets the held space as ignoring does.
    Forget,
    /// The device puts the space on its forgotten list with this grant,
    /// key 4, as an entry a notice made, in place of any such entry.
    List(EventId),
}

/// What a taken notice does to its space, by the device's own state of the
/// space ("Taking"). Key 3 speaks only for the person: a held space the
/// roster grants the device's own device member stays held, whatever key 3
/// names; an entry on the forgotten list the device made itself stays as
/// it is.
pub fn notice_effect(notice: &DeclineNotice, standing: &NoticeStanding) -> NoticeEffect {
    match standing {
        NoticeStanding::Kept => NoticeEffect::Nothing,
        NoticeStanding::Held { device, person } => {
            if !*device && !person.is_empty() && person.iter().all(|g| notice.grants.contains(g)) {
                NoticeEffect::Forget
            } else {
                NoticeEffect::Nothing
            }
        }
        NoticeStanding::Other {
            holds,
            expected,
            entry,
        } => {
            if !holds || *expected {
                return NoticeEffect::Nothing;
            }
            match entry {
                Some(entry) if !entry.noticed || entry.grants.contains(&notice.senior) => {
                    NoticeEffect::Nothing
                }
                _ => NoticeEffect::List(notice.senior),
            }
        }
    }
}
