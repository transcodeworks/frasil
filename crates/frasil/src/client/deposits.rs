//! Deposits in device mailboxes (transport.md, "Mailboxes"): welcomes,
//! leave requests and a person's list, sealed to their device.
//!
//! **A sender keeps what was refused** (transport.md, "A sender keeps what
//! was refused"). A deposit is kept at rest, in the device-wide `deposit`
//! table (at-rest.md, "Tables"), from before its first attempt until a
//! peer accepts it. One answered `busy` or `rate_limited`, or not
//! answered, or whose peer cannot be reached, is attempted again after a
//! random wait of up to a minute, doubled after each further failure to at
//! most an hour, until 30 days have passed since it was kept (at its first
//! attempt, or earlier for one kept for a peer not connected then), on the
//! upper estimate of the device's timeline: the most a peer's
//! `mailbox_retention` can be, which the device does not know. Any other
//! refusal is final. The device's upkeep attempts what is due, so a
//! restart loses none. [`Event::Delayed`], [`Event::Delivered`] and
//! [`Event::Undelivered`] tell the application. A deposit of a welcome
//! that waits no longer is dropped (admission.md, 3.10 Welcomes, "A
//! welcome that waits"), even while an attempt of it is under way: the
//! attempt keeps it again only while its record stands, and so it goes no
//! further than that attempt.
//!
//! **Paying with a token** (ext-deposit-tokens.md, 3.6), with the
//! `ext-deposit-tokens` feature: a device that holds a token of the peer
//! pays with it for every deposit there, on a connection of its own that
//! presents nothing. The token moves in one commit from the `token` table
//! to the deposit's record, and leaves the store only once the peer has
//! answered, so a deposit whose answer was lost is repeated with the same
//! item, address and token. `token_refused`, `token_expired` and
//! `token_spent` drop the token, and the item goes again at once, with
//! another or without one.
//!
//! **On a connection of its own.** Every deposit, with a token or without,
//! goes on a connection of the device's own that presents nothing else
//! ([`Bare`](crate::peer::Bare)), never on the connection that presents
//! the device's spaces: a deposit names its recipient, and the peer would
//! otherwise learn that a writer of those spaces writes to that device
//! (transport.md, 3.12 What a peer learns of a device).

use super::Device;
use super::events::Event;
use crate::error::{Error, Result};
use frasil_store::{DepositRecord, Table, TableValue};
use std::sync::PoisonError;

/// The longest a device keeps a deposit, in seconds: the most a peer's
/// `mailbox_retention` can be, 30 days.
pub(crate) const KEEP_FOR: u64 = 30 * 24 * 3_600;

/// The deadline of opening a connection of the device's own, from the
/// start of the transport to the end of the handshake.
pub(crate) const OPEN_DEADLINE: std::time::Duration = std::time::Duration::from_secs(20);

/// The first bound of the random wait before a deposit goes again, in
/// seconds.
const FIRST_WAIT: u64 = 60;

/// The last bound: an hour.
const WAIT_CAP: u64 = 3_600;

/// The bound of the wait after `attempts` attempts that failed: a minute,
/// doubled after each further one, to at most an hour.
pub(crate) fn retry_bound(attempts: u64) -> u64 {
    let doublings = u32::try_from(attempts.saturating_sub(1).min(16)).unwrap_or(16);
    FIRST_WAIT.saturating_mul(1 << doublings).min(WAIT_CAP)
}

/// A wait uniform from 0 to `bound` seconds, from 8 random bytes.
pub(crate) fn wait_with(bound: u64, random: [u8; 8]) -> u64 {
    u64::from_be_bytes(random) % bound.saturating_add(1)
}

/// How a deposit went, at its first attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Delivery {
    /// The peer accepted it.
    Delivered,
    /// It is kept and goes again later: the peer's reason, or why it was
    /// not reached.
    Delayed(String),
    /// The peer refused it for good: its reason code.
    Refused(String),
}

impl Delivery {
    /// As a result: [`Error::Delayed`] for a deposit kept to go again.
    pub(crate) fn into_result(self) -> Result<()> {
        match self {
            Self::Delivered => Ok(()),
            Self::Delayed(why) => Err(Error::Delayed(why)),
            // The device's own connector opened no connection of its own,
            // or the device gave the item up after keeping it as long as
            // it does: no peer answered so.
            Self::Refused(code) if code == UNSUPPORTED || code == EXPIRED => {
                Err(Error::Connection(format!("refused: {code}")))
            }
            Self::Refused(code) => Err(Error::refused_with(code)),
        }
    }
}

/// What one attempt's answer was.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Answer {
    /// `Accepted`.
    Accepted,
    /// `Refused`, with its reason code.
    Refused(String),
    /// No answer: why.
    Unanswered(String),
}

/// The reason a deposit is undelivered when the application's connector
/// opens no connection of the device's own.
const UNSUPPORTED: &str = "unsupported";

/// The reason a deposit is undelivered when the device gave it up after
/// keeping it [`KEEP_FOR`].
const EXPIRED: &str = "expired";

/// Whether a reason code leaves the item to go again later.
fn goes_again(code: &str) -> bool {
    matches!(code, "busy" | "rate_limited")
}

/// Whether a refusal is of the token alone: the item goes again at once
/// without it (ext-deposit-tokens.md, 3.11 A device without tokens).
#[cfg(feature = "ext-deposit-tokens")]
fn refuses_token(code: &str) -> bool {
    matches!(code, "token_refused" | "token_expired" | "token_spent")
}

impl Device {
    /// Deposits `item` in the device mailbox at `address` at the peer at
    /// `url`, and keeps it to go again until the peer takes it.
    /// `keep_at_rest` is false for an item of a space kept in memory only
    /// (at-rest.md, "A memory-only log"): it is then kept in memory, and a
    /// restart loses it.
    pub(crate) async fn deposit(
        &self,
        url: &str,
        address: [u8; 32],
        item: Vec<u8>,
        keep_at_rest: bool,
    ) -> Delivery {
        self.try_deposit(url, address, item, keep_at_rest)
            .await
            .unwrap_or_else(|error| Delivery::Delayed(error.to_string()))
    }

    /// [`Device::deposit`], with an error when the deposit could not be
    /// kept: then nothing goes.
    ///
    /// # Errors
    ///
    /// The store's; [`Error::NoRandomness`] for its ID.
    pub(crate) async fn try_deposit(
        &self,
        url: &str,
        address: [u8; 32],
        item: Vec<u8>,
        keep_at_rest: bool,
    ) -> Result<Delivery> {
        let (id, record) = self.new_deposit(url, address, item).await?;
        self.keep_deposit(&id, &record, keep_at_rest).await?;
        Ok(self.first_attempt(id, record, keep_at_rest).await)
    }

    /// Deposits a waiting welcome in its recipient's device mailbox at
    /// `address` at the peer at `url`, as [`Device::deposit`] does, its
    /// `deposit` record kept in one commit with the welcome's record that
    /// names the peer (at-rest.md, "Tables", `welcome`), or both in memory
    /// for a space kept in memory only. `due` is the `T` at which the
    /// caller found the welcome due at that peer, before it read the
    /// deposits kept to go again ([`Engine::keep_welcome_deposit`]).
    /// `None` when nothing was kept: the welcome no longer waits or is not
    /// due there at `due`, or the commit failed.
    ///
    /// [`Engine::keep_welcome_deposit`]: crate::device::Engine::keep_welcome_deposit
    pub(crate) async fn deposit_welcome(
        &self,
        url: &str,
        address: [u8; 32],
        welcome: &crate::links::Waiting,
        due: u64,
    ) -> Option<Delivery> {
        let (id, record) = self
            .new_deposit(url, address, welcome.sealed.clone())
            .await
            .ok()?;
        let put = (
            Table::Deposit,
            id.to_vec(),
            TableValue::Deposit(record.clone()),
        );
        let at_rest = self
            .engine()
            .keep_welcome_deposit(welcome, url, due, put)
            .await
            .ok()??;
        if !at_rest {
            self.keep_deposit(&id, &record, false).await.ok()?;
        }
        Some(self.first_attempt(id, record, at_rest).await)
    }

    /// A new deposit of `item` at `address` at the peer at `url`, and the
    /// ID its record is kept under.
    async fn new_deposit(
        &self,
        url: &str,
        address: [u8; 32],
        item: Vec<u8>,
    ) -> Result<([u8; 16], DepositRecord)> {
        let engine = self.engine();
        let first = engine.reading().await?;
        let id = engine.platform().nonce::<16>()?;
        Ok((
            id,
            DepositRecord {
                peer: url.trim_end_matches('/').to_owned(),
                address,
                item,
                first,
                attempts: 0,
                next: first.timeline,
                token: None,
            },
        ))
    }

    /// The first attempt of a deposit just kept.
    pub(super) async fn first_attempt(
        &self,
        id: [u8; 16],
        record: DepositRecord,
        keep_at_rest: bool,
    ) -> Delivery {
        if !self.claim_deposit(id) {
            return Delivery::Delayed("already being deposited".into());
        }
        let delivery = self.attempt_deposit(id, record, keep_at_rest).await;
        self.release_deposit(id);
        delivery
    }

    /// Takes a deposit for one attempt; false when one is under way.
    pub(super) fn claim_deposit(&self, id: [u8; 16]) -> bool {
        self.inner
            .depositing
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id)
    }

    pub(super) fn release_deposit(&self, id: [u8; 16]) {
        self.inner
            .depositing
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&id);
    }

    /// Keeps a deposit: at rest, or in memory for one of a space kept in
    /// memory only.
    pub(crate) async fn keep_deposit(
        &self,
        id: &[u8; 16],
        record: &DepositRecord,
        keep_at_rest: bool,
    ) -> Result<()> {
        if keep_at_rest {
            self.engine()
                .commit_device(
                    vec![(
                        Table::Deposit,
                        id.to_vec(),
                        TableValue::Deposit(record.clone()),
                    )],
                    Vec::new(),
                )
                .await
        } else {
            self.inner
                .unkept
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(*id, record.clone());
            Ok(())
        }
    }

    /// Keeps a deposit again with what an attempt changed, only while it is
    /// still kept: a deposit dropped while the attempt was under way, as
    /// that of a welcome that ended, stays dropped. `Ok(false)` when it
    /// was dropped.
    ///
    /// # Errors
    ///
    /// The store's: then it was not kept again, and its record at rest
    /// stands as it was.
    pub(super) async fn keep_again(
        &self,
        id: &[u8; 16],
        record: &DepositRecord,
        keep_at_rest: bool,
    ) -> Result<bool> {
        if keep_at_rest {
            return self
                .engine()
                .keep_deposit_again(id, record, Vec::new())
                .await;
        }
        match self
            .inner
            .unkept
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_mut(id)
        {
            Some(kept) => {
                *kept = record.clone();
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// Drops the deposits kept in memory under `ids`; those not kept in
    /// memory are left to their records at rest.
    pub(super) fn drop_unkept(&self, ids: &[[u8; 16]]) {
        if ids.is_empty() {
            return;
        }
        let mut unkept = self
            .inner
            .unkept
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for id in ids {
            unkept.remove(id);
        }
    }

    /// Whether a deposit is still kept in memory, for one of a space kept
    /// in memory only.
    #[cfg_attr(not(feature = "ext-deposit-tokens"), allow(dead_code))]
    pub(crate) fn kept_in_memory(&self, id: &[u8; 16]) -> bool {
        self.inner
            .unkept
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains_key(id)
    }

    /// Forgets the deposits kept in memory of welcomes that ended: those of
    /// a space kept in memory only, which no record holds. They are those
    /// of `ended`, and of the welcomes a member connection ended, which the
    /// engine keeps for this ([`Links::ended_in_memory`]).
    ///
    /// [`Links::ended_in_memory`]: crate::links::Links::ended_in_memory
    pub(super) fn forget_unkept_of(&self, ended: &[crate::links::Waiting]) {
        let by_members = self.engine().links().take_ended_in_memory();
        if ended.is_empty() && by_members.is_empty() {
            return;
        }
        let carried: std::collections::BTreeSet<([u8; 32], &[u8])> = ended
            .iter()
            .chain(&by_members)
            .map(|w| {
                (
                    frasil_transport::mailbox::address(
                        frasil_transport::mailbox::Kind::Device,
                        &w.recipient.0,
                    ),
                    w.sealed.as_slice(),
                )
            })
            .collect();
        self.inner
            .unkept
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|_, record| !carried.contains(&(record.address, record.item.as_slice())));
    }

    /// Forgets a deposit, wherever it is kept. False when it was no longer
    /// kept: dropped while an attempt of it was under way, as that of a
    /// welcome that ended. A store that fails counts as kept.
    async fn forget_deposit(&self, id: &[u8; 16]) -> bool {
        let in_memory = self
            .inner
            .unkept
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(id)
            .is_some();
        let at_rest = self.engine().forget_deposit(id).await;
        in_memory || !matches!(at_rest, Ok(false))
    }

    /// Every deposit kept, at rest and in memory, with whether it is at
    /// rest.
    pub(crate) async fn kept_deposits(&self) -> Vec<([u8; 16], DepositRecord, bool)> {
        let mut kept: Vec<_> = self
            .engine()
            .device_records(Table::Deposit)
            .await
            .unwrap_or_default()
            .into_iter()
            .filter_map(|(item, value)| match value {
                TableValue::Deposit(record) => Some((item.try_into().ok()?, record, true)),
                _ => None,
            })
            .collect();
        kept.extend(
            self.inner
                .unkept
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .iter()
                .map(|(id, record)| (*id, record.clone(), false)),
        );
        kept
    }

    /// One attempt of a deposit, and what follows from its answer.
    #[cfg_attr(
        not(feature = "ext-deposit-tokens"),
        allow(unused_mut, clippy::never_loop)
    )]
    pub(super) async fn attempt_deposit(
        &self,
        id: [u8; 16],
        mut record: DepositRecord,
        keep_at_rest: bool,
    ) -> Delivery {
        // A token refused alone sends the item again at once: at most
        // twice with a token, then without one.
        for _ in 0..3 {
            #[cfg(feature = "ext-deposit-tokens")]
            if record.token.is_none() {
                record.token = super::tokens::take(self, &id, &record, keep_at_rest).await;
            }
            let answer = match &record.token {
                #[cfg(feature = "ext-deposit-tokens")]
                Some(token) => super::tokens::spend(self, &record, token).await,
                _ => self.deposit_anonymously(&record).await,
            };
            match answer {
                Answer::Accepted => {
                    let _ = self.forget_deposit(&id).await;
                    if record.attempts > 0 {
                        self.report(Event::Delivered {
                            peer: record.peer.clone(),
                        });
                    }
                    return Delivery::Delivered;
                }
                Answer::Refused(code) if goes_again(&code) => {
                    return self.delay(id, record, code, keep_at_rest).await;
                }
                #[cfg(feature = "ext-deposit-tokens")]
                Answer::Refused(code) if record.token.is_some() && refuses_token(&code) => {
                    record.token = None;
                    // A store that fails leaves the deposit to go on
                    // without the token all the same.
                    if let Ok(false) = self.keep_again(&id, &record, keep_at_rest).await {
                        return Delivery::Delayed(code);
                    }
                }
                Answer::Refused(code) => {
                    // A refusal leaves a token unspent (ext-deposit-tokens.md,
                    // 3.7 Redeeming): it goes back to the store.
                    #[cfg(feature = "ext-deposit-tokens")]
                    if let Some(token) = record.token.take() {
                        super::tokens::give_back(self, &record.peer, token).await;
                    }
                    // One dropped while the attempt was under way, as that
                    // of a welcome that ended, is not reported.
                    if self.forget_deposit(&id).await {
                        self.report(Event::Undelivered {
                            peer: record.peer.clone(),
                            reason: code.clone(),
                        });
                    }
                    return Delivery::Refused(code);
                }
                Answer::Unanswered(why) => {
                    return self.delay(id, record, why, keep_at_rest).await;
                }
            }
        }
        self.delay(id, record, "token_refused".into(), keep_at_rest)
            .await
    }

    /// Keeps a deposit that failed to go again later, or gives it up once
    /// it has been kept [`KEEP_FOR`].
    async fn delay(
        &self,
        id: [u8; 16],
        mut record: DepositRecord,
        why: String,
        keep_at_rest: bool,
    ) -> Delivery {
        let engine = self.engine();
        let (now, random) = match (engine.reading().await, engine.platform().nonce::<8>()) {
            (Ok(now), Ok(random)) => (now, random),
            _ => return Delivery::Delayed(why),
        };
        if frasil_base::time::upper(&record.first, &now).at_least(KEEP_FOR) {
            if self.forget_deposit(&id).await {
                self.report(Event::Undelivered {
                    peer: record.peer,
                    reason: EXPIRED.into(),
                });
            }
            return Delivery::Refused(EXPIRED.into());
        }
        record.attempts = record.attempts.saturating_add(1);
        record.next = now
            .timeline
            .saturating_add(wait_with(retry_bound(record.attempts), random));
        // One dropped while the attempt was under way goes no further. A
        // store that fails leaves it as it was kept, and it is reported
        // all the same.
        if let Ok(false) = self.keep_again(&id, &record, keep_at_rest).await {
            return Delivery::Delayed(why);
        }
        self.report(Event::Delayed {
            peer: record.peer,
            reason: why.clone(),
        });
        Delivery::Delayed(why)
    }

    /// A deposit with no token, on a connection of the device's own that
    /// presents nothing (transport.md, 3.12 What a peer learns of a
    /// device): never on the connection that presents the device's spaces,
    /// since a deposit names its recipient. A connector that opens no such
    /// connection ([`Connect::bare`](super::Connect::bare)) leaves the item
    /// undelivered, `unsupported`, rather than show it beside the device's
    /// spaces.
    async fn deposit_anonymously(&self, record: &DepositRecord) -> Answer {
        let mut bare = match self.bare(&record.peer).await {
            Ok(bare) => bare,
            Err(Error::Unsupported(_)) => return Answer::Refused(UNSUPPORTED.into()),
            Err(error) => return Answer::Unanswered(error.to_string()),
        };
        let request = bare.next_request();
        let message = frasil_transport::mailbox::MailboxPut {
            request,
            address: record.address,
            item: record.item.clone(),
            kind: frasil_transport::mailbox::Kind::Device,
        }
        .encode();
        answer_of(bare.put(&message, request).await)
    }

    /// A connection of the device's own to the peer at `url` that presents
    /// nothing, opened within [`OPEN_DEADLINE`]: one that has not opened
    /// by then fails with [`Error::Timeout`].
    pub(crate) async fn bare(&self, url: &str) -> Result<crate::peer::Bare> {
        let opening = super::peers::bare(self.engine(), self.inner.connect.as_ref(), url);
        let deadline = self.sleep(OPEN_DEADLINE);
        tokio::select! {
            opened = opening => opened,
            () = deadline => Err(Error::Timeout),
        }
    }
}

impl Device {
    /// Deposits `item` in the device mailbox of `recipient` at the peer at
    /// `url` as the device deposits welcomes: kept, and sent again until
    /// the peer takes it, with a token where the device holds one. For
    /// tests of that path; the items a device sends are sealed by the
    /// procedures that make them.
    ///
    /// # Errors
    ///
    /// [`Error::Delayed`] for an item kept to go again;
    /// [`Error::Connection`] for one the peer refused for good.
    #[doc(hidden)]
    pub async fn deposit_item(
        &self,
        url: &str,
        recipient: super::MemberId,
        item: Vec<u8>,
    ) -> Result<()> {
        let address = frasil_transport::mailbox::address(
            frasil_transport::mailbox::Kind::Device,
            recipient.as_bytes(),
        );
        self.deposit(url, address, item, true).await.into_result()
    }

    /// Runs what the device's upkeep runs for deposits at once: the
    /// acknowledgements of leave requests to deposit, the kept deposits
    /// that are due, and, with deposit tokens, the draws that are due. For tests that move the device's clock.
    #[doc(hidden)]
    pub async fn deposit_upkeep(&self) {
        self.deposit_answers().await;
        retry(self).await;
        #[cfg(feature = "ext-deposit-tokens")]
        super::tokens::upkeep(self).await;
    }

    /// How many deposits the device keeps to send again.
    pub async fn waiting_deposits(&self) -> usize {
        self.kept_deposits().await.len()
    }
}

/// An answer on a [`Bare`](crate::peer::Bare) connection.
pub(crate) fn answer_of(answer: Result<std::result::Result<(), String>>) -> Answer {
    match answer {
        Ok(Ok(())) => Answer::Accepted,
        Ok(Err(code)) => Answer::Refused(code),
        Err(error) => Answer::Unanswered(error.to_string()),
    }
}

/// Attempts each kept deposit whose wait has passed: the device's upkeep
/// runs it. A deposit of a waiting welcome whose space's roster no longer
/// reaches its recipient, or whose recipient signed an event in the space
/// after the event the entry waits on, is dropped instead, with the
/// welcome (admission.md, 3.10 Welcomes, "A welcome that waits"). The kept
/// deposits and the recipients of the waiting welcomes are read once, and
/// the welcomes the due deposits carry are checked at once, so that those
/// that end take their deposits in one commit.
pub(super) async fn retry(device: &Device) {
    let Ok(now) = device.engine().reading().await else {
        return;
    };
    device.forget_unkept_of(&[]);
    // The deposits kept in memory of declines that ended or settled.
    device.drop_unkept(&device.engine().take_ended_unkept().await);
    let due: Vec<_> = device
        .kept_deposits()
        .await
        .into_iter()
        .filter(|(_, record, _)| record.next <= now.timeline)
        .collect();
    if due.is_empty() {
        return;
    }
    let carried: Vec<Option<crate::links::Waiting>> = {
        let links = device.engine().links();
        let recipients = links.recipients(|recipient| {
            frasil_transport::mailbox::address(
                frasil_transport::mailbox::Kind::Device,
                &recipient.0,
            )
        });
        due.iter()
            .map(|(_, record, _)| {
                recipients
                    .get(&record.address)
                    .and_then(|recipient| links.carried(recipient, &record.item))
            })
            .collect()
    };
    let mut welcomes = std::collections::BTreeMap::new();
    for welcome in carried.iter().flatten() {
        welcomes
            .entry((welcome.recipient, welcome.space))
            .or_insert_with(|| welcome.clone());
    }
    let waits: std::collections::BTreeSet<_> =
        super::person_grants::still_waiting(device, welcomes.into_values().collect())
            .await
            .into_iter()
            .map(|welcome| (welcome.recipient, welcome.space))
            .collect();
    for ((id, record, at_rest), welcome) in due.into_iter().zip(carried) {
        if welcome.is_some_and(|w| !waits.contains(&(w.recipient, w.space))) {
            continue;
        }
        if !device.claim_deposit(id) {
            continue;
        }
        let _ = device.attempt_deposit(id, record, at_rest).await;
        device.release_deposit(id);
    }
}

#[cfg(test)]
mod tests {
    use super::{Delivery, EXPIRED, UNSUPPORTED, retry_bound, wait_with};
    use crate::Error;

    /// A deposit the peer refused for good fails with the peer's refusal
    /// and its code; one the device's own connector could not send, or
    /// that the device gave up, with no peer answering so, is a connection
    /// that failed; one kept to go again is delayed.
    #[test]
    fn a_refused_deposit_fails_with_the_peers_code() {
        let error = Delivery::Refused("credential_refused".into())
            .into_result()
            .unwrap_err();
        assert_eq!(error.peer_code(), Some(crate::refusal::CREDENTIAL_REFUSED));
        assert_eq!(error.code(), "peer_refused");
        for own in [UNSUPPORTED, EXPIRED] {
            assert!(matches!(
                Delivery::Refused(own.into()).into_result(),
                Err(Error::Connection(_))
            ));
        }
        assert!(matches!(
            Delivery::Delayed("busy".into()).into_result(),
            Err(Error::Delayed(_))
        ));
    }

    /// transport.md, "A sender keeps what was refused": a random wait of
    /// up to a minute, doubled after each further refusal to at most an
    /// hour.
    #[test]
    fn the_waits_double_to_an_hour() {
        let bounds: Vec<u64> = (1..=9).map(retry_bound).collect();
        assert_eq!(bounds, [60, 120, 240, 480, 960, 1920, 3600, 3600, 3600]);
        assert_eq!(retry_bound(u64::MAX), 3600);
        assert_eq!(wait_with(60, [0; 8]), 0);
        assert_eq!(wait_with(60, 60_u64.to_be_bytes()), 60);
        assert_eq!(wait_with(60, 61_u64.to_be_bytes()), 0);
        assert!(wait_with(3600, [0xff; 8]) <= 3600);
    }
}
