//! What a leaver keeps of its leave requests, and the answers to them
//! (admission.md, 3.17 Leave requests, "How the leaver sends", "When the
//! items end", "The answer" and "An acknowledgement at the leaver").
//!
//! - **The leaver keeps its items.** Each request sealed to each
//!   administering device whose keys the leaver holds is kept, by the
//!   request's ID, as a `leave` record in the space's log (at-rest.md,
//!   "Tables"), in the commit that records `Left`
//!   ([`Engine::leave`](crate::advanced::Engine::leave)). A member
//!   connection with one of those devices hands that device's items over,
//!   each once on each connection ([`Engine::leave_items_for`]).
//! - **They end** when an acknowledgement of the request arrives from a
//!   device entitled to give it ([`Engine::take_leave_done`]), when the
//!   roster no longer holds in force any grant the device's requests in the
//!   space named, 30 days after they were kept, when the device asks again,
//!   or when it forgets the space ([`Engine::settle_leaves`]). The
//!   `deposit` records of a request's items go in the same commit. A
//!   request answered, by an acknowledgement or by a roster that holds
//!   neither the device member nor the person, is **acted on**: its record
//!   stays, with no item. Once the roster holds either under a grant the
//!   requests did not name, the device was granted again, and every record
//!   in the space goes. [`Engine::leave_acted_on`] reads the records and the
//!   roster.
//! - **An administering device answers** a request when it signs the
//!   removal the request asked for, and when it takes a request whose
//!   member the roster holds out by a removal, from a device that could
//!   have asked for that member, each grant it names a roster event that
//!   granted that member: a signed
//!   acknowledgement sealed to the request's signing device, sent back over
//!   the member connection the request came over, or handed over a member
//!   connection with that device while this one runs
//!   ([`Engine::answers_for`]), and in a space shown to peers also
//!   deposited at the space's peers by the client
//!   ([`Engine::take_answer_deposits`]). For one member it signs at most
//!   [`MEMBER_ANSWERS`] answers a run, and sends the latest again for its
//!   request with no new signature. Nothing of an answer is kept at rest.

use crate::device::{Engine, State};
use crate::error::{Error, Result};
use frasil_admission::leave::{LeaveDone, LeaveRequest};
use frasil_crypto::device::{DeviceId, KeySource};
use frasil_events::EventId;
use frasil_space::{Level, MemberRef, MemberType, Standing};
use frasil_store::LeaveRecord;
use frasil_store::tables::{Table, TableValue};
use frasil_transport::mailbox;
use std::collections::{BTreeSet, VecDeque};

/// How long a leaver keeps a request's items, on its timeline from when
/// it kept them: `mailbox_retention`'s most, 30 days, as for a deposit
/// (admission.md, 3.17 Leave requests, "When the items end").
pub(crate) const KEEP_ITEMS: u64 = 30 * 24 * 3_600;

/// The most answers an administering device keeps in memory to hand over
/// a member connection, the most it keeps waiting to be deposited, and the
/// most members whose latest answer it keeps ("The answer").
pub(crate) const ANSWERS: usize = 256;

/// The most answers an administering device signs for one member in a run
/// ("The answer"): a leaver whose answer was lost hands the same request
/// over again and gets the latest answer again; one that asks again gets
/// a new one, up to this many in all.
pub(crate) const MEMBER_ANSWERS: u8 = 4;

/// The member a `leave` record names (at-rest.md, "Tables", key 4).
pub(crate) fn record_member(record: &LeaveRecord) -> MemberRef {
    record_member_of(record.member)
}

/// A member as a record names it, by its type and ID.
pub(crate) fn record_member_of((kind, id): (u64, [u8; 32])) -> MemberRef {
    let kind = MemberType::from_code(kind).unwrap_or(MemberType::Device);
    MemberRef { kind, id }
}

/// A member as a `leave` record names it.
pub(crate) fn member_of_record(member: &MemberRef) -> (u64, [u8; 32]) {
    (member.kind.code(), member.id)
}

/// A leave request this device sent in a space, as its `leave` record
/// keeps it.
#[derive(Debug, Clone)]
pub(crate) struct Sent {
    /// The request ID.
    pub request: [u8; 16],
    /// Its record: the items kept to hand over, and when they were kept;
    /// none once the request is acted on.
    pub record: LeaveRecord,
}

/// An acknowledgement an administering device sends: to the device that
/// signed the request, in the space the request named.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Answer {
    /// The space.
    pub space: EventId,
    /// The device that signed the request.
    pub to: DeviceId,
    /// The request ID.
    pub request: [u8; 16],
    /// The acknowledgement, sealed to that device as a device mailbox item.
    #[cfg_attr(
        not(any(feature = "server", feature = "iroh", feature = "server-socket")),
        allow(dead_code)
    )]
    pub item: Vec<u8>,
    /// The peers, by origin, whose deposits of it are still to be kept,
    /// after an upkeep kept the others; empty for every peer of the space
    /// the device knows.
    #[cfg_attr(
        not(any(feature = "server", feature = "iroh", feature = "server-socket")),
        allow(dead_code)
    )]
    pub at: Vec<String>,
}

/// An item a leaver hands over a member connection.
#[cfg_attr(not(feature = "iroh"), allow(dead_code))]
#[derive(Debug, Clone)]
pub(crate) struct Handing {
    /// The space the request is for.
    pub space: EventId,
    /// The request ID.
    pub request: [u8; 16],
    /// The request sealed to the other device's mailbox.
    pub item: Vec<u8>,
}

/// The answers an administering device made for one member in a run.
#[derive(Debug, Clone)]
pub(crate) struct Made {
    /// The space.
    pub space: EventId,
    /// The member the requests named.
    pub member: MemberRef,
    /// How many answers it signed for the member.
    pub count: u8,
    /// The latest, sent again for a request with its request ID.
    pub latest: Answer,
}

/// What a device keeps of answers to leave requests, besides the requests
/// it holds ([`crate::leave_requests::LeaveState`]).
#[derive(Debug, Default)]
pub(crate) struct Answers {
    /// Answers to hand over a member connection with their device, oldest
    /// first, at most [`ANSWERS`]; each goes once handed over.
    pub to_hand: VecDeque<Answer>,
    /// Answers for the client to deposit at the space's peers, oldest
    /// first, at most [`ANSWERS`].
    pub to_deposit: VecDeque<Answer>,
    /// The answers made for each member in this run, the member answered
    /// first first, at most [`ANSWERS`] members; none goes before the run
    /// ends, so that the bound of [`MEMBER_ANSWERS`] holds for each.
    pub made: VecDeque<Made>,
}

/// What an administering device does for a request it answers ("The
/// answer").
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Turn {
    /// Sends the latest answer for the member again, with no new signature.
    Again(Answer),
    /// Signs a new answer.
    Sign,
    /// Answers nothing.
    Refuse,
}

impl Answers {
    /// What the device does for `request` for its member in `space`: the
    /// latest answer made for the member again for a request with its
    /// request ID and signing device; otherwise a new one when `removal`
    /// (the device signs the removal the request asked for), or, in the
    /// second case, for a member it keeps that has fewer than
    /// [`MEMBER_ANSWERS`], or for another while it keeps fewer than
    /// [`ANSWERS`] members; otherwise none.
    pub(crate) fn turn(&self, space: &EventId, request: &LeaveRequest, removal: bool) -> Turn {
        let held = self
            .made
            .iter()
            .find(|m| m.space == *space && m.member == request.member);
        match held {
            Some(held)
                if held.latest.request == request.request && held.latest.to == request.device =>
            {
                Turn::Again(held.latest.clone())
            }
            Some(held) if !removal && held.count >= MEMBER_ANSWERS => Turn::Refuse,
            None if !removal && self.made.len() >= ANSWERS => Turn::Refuse,
            _ => Turn::Sign,
        }
    }

    /// Counts a new answer for `member` and keeps it as its latest. Once
    /// [`ANSWERS`] members are kept, an answer for another, which only a
    /// removal makes, is kept nowhere.
    pub(crate) fn made(&mut self, member: MemberRef, answer: &Answer) {
        if let Some(held) = self
            .made
            .iter_mut()
            .find(|m| m.space == answer.space && m.member == member)
        {
            held.count = held.count.saturating_add(1);
            held.latest = answer.clone();
        } else if self.made.len() < ANSWERS {
            self.made.push_back(Made {
                space: answer.space,
                member,
                count: 1,
                latest: answer.clone(),
            });
        }
    }

    /// Keeps an answer to send: to deposit when `deposit`, and to hand
    /// over a member connection with its device when `hand`, unless one for
    /// the same request waits already. Past [`ANSWERS`] waiting either
    /// way, the oldest goes.
    pub(crate) fn queue(&mut self, answer: Answer, deposit: bool, hand: bool) {
        if deposit {
            if self.to_deposit.len() >= ANSWERS {
                self.to_deposit.pop_front();
            }
            self.to_deposit.push_back(answer.clone());
        }
        if !hand
            || self
                .to_hand
                .iter()
                .any(|held| held.to == answer.to && held.request == answer.request)
        {
            return;
        }
        if self.to_hand.len() >= ANSWERS {
            self.to_hand.pop_front();
        }
        self.to_hand.push_back(answer);
    }
}

impl Engine {
    /// The acknowledgement of `request`, which this device answers in
    /// `space`: signed by this device and sealed to the request's signing
    /// device, with the keys that verified the request (step 2).
    ///
    /// # Errors
    ///
    /// `NoHybridKey` when the signing device's keys are not held;
    /// [`Error::NoRandomness`].
    pub(crate) fn answer(
        &self,
        state: &State,
        space: &EventId,
        request: &LeaveRequest,
    ) -> Result<Vec<u8>> {
        let keys = state
            .keys()
            .device_keys(&request.device)
            .filter(|keys| keys.device_id() == request.device)
            .ok_or(Error::Class("NoHybridKey"))?;
        let signed = LeaveDone {
            space: space.0,
            request: request.request,
            device: self.device_id(),
        }
        .sign(self.signer());
        let randomness = self
            .platform()
            .draw::<{ frasil_crypto::wrap::ENCAPSULATION_RANDOMNESS }>()?;
        mailbox::seal_leave_done_item_with(&signed, &keys, &randomness).map_err(Error::class)
    }

    /// The answer to `request` for its member in `space` ("The answer"),
    /// as [`Answers::turn`] decides: the latest made for the member again,
    /// or a new one, signed and counted. Returns the answer and whether it
    /// is new.
    pub(crate) fn answer_once(
        &self,
        state: &mut State,
        space: &EventId,
        request: &LeaveRequest,
        removal: bool,
    ) -> Option<(Answer, bool)> {
        match state.leaves.answers.turn(space, request, removal) {
            Turn::Again(answer) => return Some((answer, false)),
            Turn::Refuse => return None,
            Turn::Sign => {}
        }
        let item = self.answer(state, space, request).ok()?;
        let answer = Answer {
            space: *space,
            to: request.device,
            request: request.request,
            item,
            at: Vec::new(),
        };
        state.leaves.answers.made(request.member, &answer);
        Some((answer, true))
    }

    /// Keeps an answer to send: when it is `new` in a space shown to
    /// peers, to deposit there, and when `hand`, to hand over a member
    /// connection with its device, unless one for the same request waits
    /// already ("The answer"). Past [`ANSWERS`] waiting either way, the
    /// oldest goes.
    pub(crate) fn queue_answer(&self, state: &mut State, answer: Answer, new: bool, hand: bool) {
        let deposit = new && Self::shown_in(state, &answer.space);
        state.leaves.answers.queue(answer, deposit, hand);
    }

    /// The answers waiting to be handed over a member connection with
    /// `remote`, at most `most` of them, oldest first, taken out: each is
    /// handed over once.
    #[cfg_attr(not(feature = "iroh"), allow(dead_code))]
    pub(crate) async fn answers_for(&self, remote: &DeviceId, most: usize) -> Vec<Vec<u8>> {
        let mut state = self.lock().await;
        let to_hand = std::mem::take(&mut state.leaves.answers.to_hand);
        let mut mine = Vec::new();
        let mut rest = VecDeque::with_capacity(to_hand.len());
        for answer in to_hand {
            if answer.to == *remote && mine.len() < most {
                mine.push(answer.item);
            } else {
                rest.push_back(answer);
            }
        }
        state.leaves.answers.to_hand = rest;
        mine
    }

    /// Keeps an answer this device could not send back over the member
    /// connection its request came over, to hand over later ("The
    /// answer").
    #[cfg_attr(not(feature = "iroh"), allow(dead_code))]
    pub(crate) async fn keep_answer(&self, to: DeviceId, item: Vec<u8>) {
        let mut state = self.lock().await;
        let held = state
            .leaves
            .answers
            .made
            .iter()
            .find(|m| m.latest.to == to && m.latest.item == item)
            .map(|m| m.latest.clone());
        if let Some(answer) = held {
            self.queue_answer(&mut state, answer, false, true);
        }
    }

    /// The answers to deposit at the peers of their spaces, taken out: the
    /// client deposits each in its device's mailbox as a leaver deposits
    /// its requests ("The answer").
    #[cfg_attr(
        not(any(feature = "server", feature = "iroh", feature = "server-socket")),
        allow(dead_code)
    )]
    pub(crate) async fn take_answer_deposits(&self) -> Vec<Answer> {
        std::mem::take(&mut self.lock().await.leaves.answers.to_deposit).into()
    }

    /// Puts back answers the client could not keep deposits of yet, to try
    /// again at its next upkeep, oldest first ("The answer").
    #[cfg_attr(
        not(any(feature = "server", feature = "iroh", feature = "server-socket")),
        allow(dead_code)
    )]
    pub(crate) async fn put_back_answer_deposits(&self, answers: Vec<Answer>) {
        let mut state = self.lock().await;
        let to_deposit = &mut state.leaves.answers.to_deposit;
        for answer in answers.into_iter().rev() {
            if to_deposit.len() >= ANSWERS {
                break;
            }
            to_deposit.push_front(answer);
        }
    }

    /// The items this device keeps for `remote` to hand over a member
    /// connection with it: of each request it sent that is not acted on,
    /// in a space it still holds, and of each pending decline, the request
    /// sealed to `remote`. The
    /// items whose 30 days have passed, or that the roster settled, end
    /// first ("How the leaver sends", "When the items end").
    #[cfg_attr(not(feature = "iroh"), allow(dead_code))]
    pub(crate) async fn leave_items_for(&self, remote: &DeviceId) -> Vec<Handing> {
        let mut state = self.lock().await;
        let spaces: Vec<EventId> = state.leaves.sent.keys().copied().collect();
        for space in spaces {
            // A store that fails leaves the items as they were: the
            // timeline check below still holds back the expired ones.
            let _ = self.settle_in(&mut state, &space).await;
        }
        let now = self.timeline_now(&mut state);
        let mut out = Vec::new();
        for (space, sent) in &state.leaves.sent {
            if !state.replicas.contains_key(space) {
                continue;
            }
            for request in sent {
                if now.saturating_sub(request.record.since) >= KEEP_ITEMS {
                    continue;
                }
                if let Some((_, item)) = request
                    .record
                    .items
                    .iter()
                    .find(|(device, _)| *device == remote.0)
                {
                    out.push(Handing {
                        space: *space,
                        request: request.request,
                        item: item.clone(),
                    });
                }
            }
        }
        // A pending decline's items too, though the device no longer
        // follows its space (admission.md, 3.10 Welcomes, "A declined
        // welcome").
        out.extend(Self::decline_items_for(&state, remote, now));
        out
    }

    /// Whether this device's leave in a space is acted on (admission.md,
    /// 3.17 Leave requests, "When the items end"): it keeps records of the
    /// requests it sent there since it last asked, each acted on, by an
    /// acknowledgement or by the roster; the roster holds in force no grant
    /// of its device member or its person that the requests did not name,
    /// so it was not granted again; and each of the two that holds in
    /// force a grant they named has a record of a request for it, so a
    /// request never answered, or gone with its 30 days, leaves it false.
    /// The records are settled against the roster first, under the same
    /// lock ([`Engine::settle_leaves`]), so that it is true as soon as the
    /// device holds its removal. False for a space where it sent none, or
    /// forgot.
    pub async fn leave_acted_on(&self, space: EventId) -> bool {
        let mut state = self.lock().await;
        // A store that fails leaves the records as they were, and the
        // answer is theirs.
        let _ = self.settle_in(&mut state, &space).await;
        self.acted_on_in(&state, &space)
    }

    /// [`Engine::leave_acted_on`] under the lock.
    fn acted_on_in(&self, state: &State, space: &EventId) -> bool {
        let Some(sent) = state.leaves.sent.get(space) else {
            return false;
        };
        if sent.is_empty() || !sent.iter().all(|s| s.record.acted_on()) {
            return false;
        }
        let Some(replica) = state.replicas.get(space) else {
            return false;
        };
        let named = state.leaves.left.get(space);
        let roster = replica.roster();
        self.own_members(state).iter().all(|member| {
            let Some(held) = roster.state(member) else {
                return true;
            };
            let named_in_force = held
                .grants
                .iter()
                .any(|grant| named.is_some_and(|named| named.contains(grant)));
            let other = held
                .grants
                .iter()
                .any(|grant| !named.is_some_and(|named| named.contains(grant)));
            !other && (!named_in_force || sent.iter().any(|s| record_member(&s.record) == *member))
        })
    }

    /// This device's own device member and its person, the members a leave
    /// request of its names.
    fn own_members(&self, state: &State) -> Vec<MemberRef> {
        [
            Some(MemberRef::device(self.device_id())),
            state.person.map(MemberRef::person),
        ]
        .into_iter()
        .flatten()
        .collect()
    }

    /// Takes an item of this device's own device mailbox that `remote`
    /// handed over a member connection (transport.md, "Over a member
    /// connection"): a leave request only from its signing device, and a
    /// leave acknowledgement only from its signing device; anything else is
    /// dropped. Returns the acknowledgement to send back on that
    /// connection, when this device answers the request ("The answer").
    ///
    /// # Errors
    ///
    /// The item's classes; `UnknownContent` for any other content name;
    /// `WrongApprover` for a request or an acknowledgement another device
    /// signed; the content's own.
    #[cfg_attr(not(feature = "iroh"), allow(dead_code))]
    pub(crate) async fn take_handed_item(
        &self,
        remote: &DeviceId,
        item: &[u8],
    ) -> Result<Option<Vec<u8>>> {
        let opened = mailbox::open_item(
            item,
            &self.device_id(),
            self.xwing_seed(),
            mailbox::content::implemented,
        )
        .map_err(Error::class)?;
        if opened.content == mailbox::content::LEAVE_REQUEST {
            let read =
                crate::leave_requests::read_leave(&opened.body).ok_or(Error::Class("Malformed"))?;
            if read.device() != remote {
                return Err(Error::Class("WrongApprover"));
            }
            let space = EventId(*read.space());
            let (taken, answer) = self
                .take_request_over(space, &opened.body, false, true)
                .await;
            return match (taken, answer) {
                (_, Some(answer)) => Ok(Some(answer)),
                (taken, None) => taken.map(|()| None),
            };
        }
        if opened.content == mailbox::content::LEAVE_DONE {
            let read = LeaveDone::read(&opened.body).map_err(Error::class)?;
            if read.device != *remote {
                return Err(Error::Class("WrongApprover"));
            }
            self.take_leave_done(&opened.body).await?;
            return Ok(None);
        }
        Err(Error::Class("UnknownContent"))
    }

    /// Takes a signed leave acknowledgement at the leaver (admission.md,
    /// 3.17 Leave requests, "An acknowledgement at the leaver"): one that
    /// names a request this device keeps in the space, not acted on, from
    /// a device the request was sealed to, whose signature verifies, and
    /// whose signer the merged roster holds at `administer` or as the
    /// author of a removal that holds the request's member out, ends that
    /// request's items and its deposits, and the request is acted on. Once
    /// that makes the leave acted on ([`Engine::leave_acted_on`]), holders
    /// of [`Engine::leave_acted`] hear of the space, unless the roster
    /// settled its requests first, as when the device holds its removal:
    /// then the acknowledgement is `UnknownRequest`, and nothing is told
    /// twice. One for a request of a pending decline is checked against
    /// the decline's record instead ("At a decliner"): from a device the
    /// record lists, it ends the request's items, and once each request had
    /// one the decline is confirmed, and the application hears it once.
    ///
    /// # Errors
    ///
    /// `Malformed`, `UnsupportedVersion`, `UnknownRequest`, `NoHybridKey`,
    /// `BadSignature`, `NotAnAdministrator`; the store's. A refusal changes
    /// nothing.
    pub async fn take_leave_done(&self, signed: &[u8]) -> Result<()> {
        let read = LeaveDone::read(signed).map_err(Error::class)?;
        let space = EventId(read.space);
        let mut state = self.lock().await;
        // The roster may have settled the requests already: an
        // acknowledgement then tells nothing more.
        self.settle_in(&mut state, &space).await?;
        // A request ID names a request of a `leave` record or of a
        // `declined` one: the first are looked at first ("At a decliner").
        let leaving = state
            .leaves
            .sent
            .get(&space)
            .is_some_and(|sent| sent.iter().any(|s| s.request == read.request));
        if !leaving && Self::declines_request(&state, &space, &read.request) {
            // A decline 30 days old is unconfirmed first.
            let settled = self.settle_declines_in(&mut state).await?;
            let confirmed = self.take_decline_done(&mut state, &space, signed).await;
            drop(state);
            for news in settled {
                self.tell_settled(news);
            }
            if confirmed? {
                self.tell_settled(crate::declines::Settled::Confirmed(space));
            }
            return Ok(());
        }
        let done = {
            let sent = state.leaves.sent.get(&space);
            let member = sent.and_then(|sent| {
                sent.iter()
                    .find(|s| s.request == read.request)
                    .map(|s| record_member(&s.record))
            });
            // 5: at administer in the merged roster, or the author of a
            // removal that holds the request's member out there.
            let entitled = |done: &LeaveDone| {
                let Some(replica) = state.replicas.get(&space) else {
                    return false;
                };
                let roster = replica.roster();
                roster.level(&MemberRef::device(done.device)) == Some(Level::Administer)
                    || member.is_some_and(|member| {
                        matches!(
                            roster.standing(&member),
                            Some(Standing::Out { removed_by }) if removed_by.iter().any(|id| {
                                replica.event(*id).is_some_and(|e| *e.author() == done.device)
                            })
                        )
                    })
            };
            LeaveDone::verify(
                signed,
                |named, request, device| {
                    *named == space.0
                        && sent.is_some_and(|sent| {
                            sent.iter().any(|s| {
                                s.request == *request
                                    && !s.record.acted_on()
                                    && s.record.items.iter().any(|(d, _)| *d == device.0)
                            })
                        })
                },
                &state.keys(),
                entitled,
            )
            .map_err(Error::class)?
        };
        self.end_requests(&mut state, &space, &[done.request], true)
            .await?;
        let acted = self.acted_on_in(&state, &space);
        drop(state);
        if acted {
            self.report_leave_acted(space);
        }
        Ok(())
    }

    /// Ends the items of the requests this device sent in each space whose
    /// time is up, or that the roster settled ("When the items end"): what
    /// the device's upkeep runs.
    ///
    /// # Errors
    ///
    /// The store's.
    pub(crate) async fn settle_leaves(&self) -> Result<()> {
        let mut state = self.lock().await;
        let spaces: Vec<EventId> = state.leaves.sent.keys().copied().collect();
        for space in spaces {
            self.settle_in(&mut state, &space).await?;
        }
        Ok(())
    }

    /// [`Engine::settle_leaves`] for one space, under the lock ("When the
    /// items end"): once the roster holds this device's member or its
    /// person under a grant the requests did not name, the device was
    /// granted again, and every record in the space goes; once it holds
    /// neither under any grant, every request there is acted on, with
    /// nothing told but the removal the roster shows; and the requests not
    /// acted on whose 30 days have passed end, and go with their records.
    /// The roster settles nothing while the device does not hold it.
    pub(crate) async fn settle_in(&self, state: &mut State, space: &EventId) -> Result<()> {
        if !state.leaves.sent.contains_key(space) {
            return Ok(());
        }
        match self.in_force(state, space) {
            Some(InForce::Other) => {
                let all: Vec<[u8; 16]> =
                    state.leaves.sent[space].iter().map(|s| s.request).collect();
                self.end_requests(state, space, &all, false).await?;
                return Ok(());
            }
            Some(InForce::Nothing) => {
                let pending: Vec<[u8; 16]> = state.leaves.sent[space]
                    .iter()
                    .filter(|s| !s.record.acted_on())
                    .map(|s| s.request)
                    .collect();
                if !pending.is_empty() {
                    self.end_requests(state, space, &pending, true).await?;
                }
            }
            Some(InForce::Named) | None => {}
        }
        let now = self.timeline_now(state);
        let expired: Vec<[u8; 16]> = state
            .leaves
            .sent
            .get(space)
            .into_iter()
            .flatten()
            .filter(|s| !s.record.acted_on() && now.saturating_sub(s.record.since) >= KEEP_ITEMS)
            .map(|s| s.request)
            .collect();
        if !expired.is_empty() {
            self.end_requests(state, space, &expired, false).await?;
        }
        Ok(())
    }

    /// What the merged roster holds in force for this device's own device
    /// member and its person, against the grants its requests in the space
    /// named (`state` key 4); `None` while it does not hold the space's
    /// roster.
    fn in_force(&self, state: &State, space: &EventId) -> Option<InForce> {
        let replica = state.replicas.get(space)?;
        let named = state.leaves.left.get(space);
        let roster = replica.roster();
        let grants: Vec<EventId> = self
            .own_members(state)
            .iter()
            .filter_map(|member| roster.state(member))
            .flat_map(|member| member.grants.iter().copied())
            .collect();
        Some(
            if grants
                .iter()
                .any(|grant| !named.is_some_and(|named| named.contains(grant)))
            {
                InForce::Other
            } else if grants.is_empty() {
                InForce::Nothing
            } else {
                InForce::Named
            },
        )
    }

    /// Ends the items of `requests` in `space`, in one commit with the
    /// `deposit` records whose item is one of them: `acted` keeps each
    /// record as acted on, with no item; otherwise the records go.
    ///
    /// # Errors
    ///
    /// The store's: then nothing ends.
    pub(crate) async fn end_requests(
        &self,
        state: &mut State,
        space: &EventId,
        requests: &[[u8; 16]],
        acted: bool,
    ) -> Result<()> {
        let Some(sent) = state.leaves.sent.get(space) else {
            return Ok(());
        };
        let ending: Vec<&Sent> = sent
            .iter()
            .filter(|s| requests.contains(&s.request))
            .collect();
        if ending.is_empty() {
            return Ok(());
        }
        let items: BTreeSet<Vec<u8>> = ending
            .iter()
            .flat_map(|s| s.record.items.iter().map(|(_, item)| item.clone()))
            .collect();
        let at_rest = state.vault.has_log(&space.0) && !state.vault.is_memory_only(&space.0);
        let mut batch = crate::at_rest::Batch::default();
        if at_rest {
            for s in &ending {
                if acted {
                    state.vault.put(
                        &mut batch,
                        &space.0,
                        Table::Leave,
                        &s.request,
                        &TableValue::Leave(LeaveRecord {
                            items: Vec::new(),
                            since: s.record.since,
                            member: s.record.member,
                        }),
                    )?;
                } else {
                    state
                        .vault
                        .delete(&mut batch, &space.0, Table::Leave, &s.request);
                }
            }
        }
        if !items.is_empty() {
            for (id, value) in state.vault.scan_device(Table::Deposit).await? {
                if let TableValue::Deposit(deposit) = value
                    && items.contains(&deposit.item)
                {
                    state.vault.delete_device(&mut batch, Table::Deposit, &id);
                }
            }
        }
        state.vault.commit(batch).await?;
        let sent = state.leaves.sent.entry(*space).or_default();
        if acted {
            for s in sent.iter_mut() {
                if requests.contains(&s.request) {
                    s.record.items.clear();
                }
            }
        } else {
            sent.retain(|s| !requests.contains(&s.request));
        }
        Ok(())
    }

    /// Loads the `leave` records of each space this device holds as it
    /// opens, and deletes those whose 30 days have passed, with their
    /// `deposit` records (at-rest.md, "Tables", `leave`).
    ///
    /// # Errors
    ///
    /// The store's.
    pub(crate) async fn load_leaves(&self) -> Result<()> {
        let mut state = self.lock().await;
        let spaces: Vec<[u8; 32]> = state
            .vault
            .logs()
            .filter(|(_, kind)| *kind == frasil_store::tables::LogKind::Space)
            .map(|(log, _)| *log)
            .collect();
        for log in spaces {
            let mut sent = Vec::new();
            for (item, value) in state.vault.scan(&log, Table::Leave).await? {
                let (TableValue::Leave(record), Ok(request)) =
                    (value, <[u8; 16]>::try_from(&item[..]))
                else {
                    continue;
                };
                sent.push(Sent { request, record });
            }
            if !sent.is_empty() {
                state.leaves.sent.insert(EventId(log), sent);
            }
        }
        let spaces: Vec<EventId> = state.leaves.sent.keys().copied().collect();
        let now = self.timeline_now(&mut state);
        for space in spaces {
            let expired: Vec<[u8; 16]> = state.leaves.sent[&space]
                .iter()
                .filter(|s| {
                    !s.record.acted_on() && now.saturating_sub(s.record.since) >= KEEP_ITEMS
                })
                .map(|s| s.request)
                .collect();
            if !expired.is_empty() {
                self.end_requests(&mut state, &space, &expired, false)
                    .await?;
            }
        }
        Ok(())
    }
}

/// What the merged roster holds in force for a leaver's own members,
/// against the grants its requests named.
enum InForce {
    /// Neither member under any grant: removed.
    Nothing,
    /// Only grants the requests named.
    Named,
    /// A grant the requests did not name: granted again.
    Other,
}
