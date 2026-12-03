//! Guests in admission (ext-guests.md, feature `ext-guests`): offer key 13
//! and the guest's offer.
//!
//! The offer of an admission by code carries the guest preset's `session`
//! and `expires_at` (offer keys 7 and 13), and admission.md's check that the
//! grant matches the offer covers both ("The guest preset"). A guest leaves
//! by admission.md's leave request, which is core ([`crate::leave`]).

use crate::{AdmissionClass, Offer, malformed};
use frasil_base::cbor::Map;
use frasil_space::change::key;
use frasil_space::ext_guests::Preset;

/// Offer key 13, a session's expiry: an unsigned, only beside `session`
/// ("The guest preset").
///
/// # Errors
///
/// `Malformed` for key 13 without a session, or not an unsigned.
pub(crate) fn read_offer_expiry(map: &Map, session: bool) -> Result<Option<u64>, AdmissionClass> {
    let Some(value) = map.get(&key::EXPIRES_AT) else {
        return Ok(None);
    };
    if !session {
        return Err(malformed());
    }
    Ok(Some(value.as_unsigned()?))
}

/// The offer of a guest's admission by code: the preset's level,
/// capabilities, label, history, `session` and `expires_at`.
pub fn guest_offer(preset: &Preset) -> Offer {
    let mut offer = Offer::new(preset.level, preset.history);
    offer.capabilities = preset.capabilities();
    offer.label = preset.label.clone();
    offer.session = Some(preset.session);
    offer.expires_at = preset.expires_at;
    offer
}
