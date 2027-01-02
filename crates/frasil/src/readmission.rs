//! A device joiner that the space's roster grants already (admission.md,
//! 3.2 The approver, "A device in the roster already"): the grant an
//! approver signs once the code matched, for a newcomer that may hold a
//! grant from an earlier exchange whose welcome it never took.
//!
//! The roster refuses a second grant of a member (`AlreadyMember`,
//! roster.md, 3.6 Authority at the place), and the earlier grant cannot be
//! the Result: the joiner requires every head of the Response in the
//! admitting event's past ("Accepting a grant", step 3), and the Response's
//! heads hold that grant or what follows it. So the approver removes the
//! device and grants it once more, but only when the earlier grant gives
//! what the offer gives ([`frasil_admission::readmission`], steps 1 to 4)
//! and the approver's log shows that the device took nothing of it (step
//! 5, here). In every other case it signs nothing.

use crate::device::Engine;
use crate::error::{Error, Result};
use crate::replica::Replica;
use crate::writer::WrapOf;
use frasil_admission::readmission::{Readmission, readmission};
use frasil_crypto::device::DeviceId;
use frasil_events::EventId;
use frasil_space::{Change, MemberRef};
use std::collections::BTreeMap;

/// How many of the device's events above its grant the approver looks at;
/// more than this are not shown to hold nothing.
const CHAIN_STEPS: usize = 64;

/// Steps 1 to 5 at the replica's view, for `approver`, the device that
/// signs: [`Readmission::Evidence`] once step 5 has shown that the device
/// took nothing of that grant, and `AlreadyMember` when it has not.
fn decide(
    replica: &Replica,
    approver: &DeviceId,
    device: &DeviceId,
    grant: &Change,
) -> Readmission {
    let state = replica.roster().state(&MemberRef::device(*device));
    match readmission(approver, device, state, grant) {
        Readmission::Evidence(earlier) if !took_nothing(replica, device, earlier) => {
            Readmission::AlreadyMember
        }
        verdict => verdict,
    }
}

/// Step 5: whether the replica shows that `device` took nothing of `grant`.
/// The replica holds the grant's event placed, at height `h`, and is no
/// partial replica; it holds no event of the device that it has not
/// placed (pending, waiting, witnessed), and no stub of one above `h`; the
/// device's placed events above `h` are at most [`CHAIN_STEPS`], each
/// accepted in full (events.md, "Accepted in full, and what is cited"),
/// and a walk of their past never meets the grant, nor a cut above `h`
/// ([`Replica::past_avoids`]). An event at or below `h` cannot have the
/// grant in its past, so the device's events there are not looked at.
fn took_nothing(replica: &Replica, device: &DeviceId, grant: EventId) -> bool {
    let Some(log) = replica.log() else {
        return false;
    };
    if !log.contains(grant) || replica.is_partial() {
        return false;
    }
    let Some(floor) = log.height(grant) else {
        return false;
    };
    if replica.holds_unplaced_by(device, floor) {
        return false;
    }
    let mut above = Vec::new();
    for event in log.chain_rev(device) {
        if log.height(event).is_some_and(|height| height > floor) {
            if above.len() == CHAIN_STEPS || !replica.accepted(&event) {
                return false;
            }
            above.push(event);
        }
    }
    replica.past_avoids(above, grant, floor)
}

impl Engine {
    /// Steps 1 to 5 of admission.md, 3.2 The approver, "A device in the
    /// roster already", at this device's current view, signing nothing:
    /// what an administrator in setup decides before it sends the Offer
    /// (3.8 Setup).
    ///
    /// # Errors
    ///
    /// `SelfGrant` or `AlreadyMember` as
    /// [`sign_code_grant`](Self::sign_code_grant) refuses; the replica's.
    #[cfg(feature = "iroh")]
    pub(crate) async fn check_code_grant(&self, space: EventId, grant: &Change) -> Result<()> {
        let Some(device) = grant.member.and_then(|member| member.device_id()) else {
            return Ok(());
        };
        let me = self.device_id();
        if device == me {
            return Err(Error::Class("SelfGrant"));
        }
        match self
            .read(&space, |replica| decide(replica, &me, &device, grant))
            .await?
        {
            Readmission::SelfGrant => Err(Error::Class("SelfGrant")),
            Readmission::AlreadyMember => Err(Error::Class("AlreadyMember")),
            Readmission::Grant | Readmission::Evidence(_) => Ok(()),
        }
    }

    /// Signs `grant`, the grant of a joiner the code authenticated, as
    /// step 15 of admission.md, 3.2 The approver says, with "A device in
    /// the roster already": for a device the roster grants directly, when
    /// that grant gives what `grant` gives and the device took nothing of
    /// it, a removal of the device in one roster event, then the grant in
    /// another that follows it. Returns the event that grants the joiner,
    /// and each recipient's wrap in it.
    ///
    /// `still` is asked under the lock each roster event is signed under,
    /// first thing once the lock is taken: a failure signs nothing more,
    /// and is returned. What follows under the
    /// same lock, the publication of this device's lists in the space, the
    /// checks of its level and ranks, the event, any rotation it needs and
    /// the store's commit, reads nothing of the exchange. An approver looks
    /// there for the joiner's Cancel, as the last thing it reads before it
    /// signs (admission.md, 3.2 The approver, "While the person
    /// compares").
    ///
    /// # Errors
    ///
    /// `SelfGrant` for this device, with nothing read; `AlreadyMember` for
    /// any other device the roster grants directly: nothing is signed.
    /// `still`'s failure. Otherwise as [`Engine::sign_roster`].
    pub(crate) async fn sign_code_grant(
        &self,
        space: EventId,
        grant: Change,
        mut still: impl FnMut() -> Result<()>,
    ) -> Result<(EventId, BTreeMap<DeviceId, WrapOf>)> {
        let Some(device) = grant.member.and_then(|member| member.device_id()) else {
            return self
                .sign_roster_guarded(space, vec![grant], |_| still())
                .await;
        };
        let me = self.device_id();
        if device == me {
            return Err(Error::Class("SelfGrant"));
        }
        // Refused before a removal is signed for it, as it is when signed.
        self.read(&space, |replica| {
            crate::device::refuses_from_now_on(replica, std::slice::from_ref(&grant))
        })
        .await??;
        let decision = self
            .read(&space, |replica| decide(replica, &me, &device, &grant))
            .await?;
        match decision {
            Readmission::Grant => {
                return self
                    .sign_roster_guarded(space, vec![grant], |_| still())
                    .await;
            }
            Readmission::SelfGrant => return Err(Error::Class("SelfGrant")),
            Readmission::AlreadyMember => return Err(Error::Class("AlreadyMember")),
            Readmission::Evidence(_) => {}
        }
        // The decision again, under the lock the removal is signed under.
        let member = MemberRef::device(device);
        self.sign_roster_guarded(space, vec![Change::remove(member)], |replica| match decide(
            replica, &me, &device, &grant,
        ) {
            Readmission::Evidence(_) => still(),
            _ => Err(Error::Class("AlreadyMember")),
        })
        .await?;
        self.sign_roster_guarded(space, vec![grant], |replica| {
            if replica.roster().is_in(&member) {
                Err(Error::Class("AlreadyMember"))
            } else {
                still()
            }
        })
        .await
    }

    /// What an approver ends with when the joiner's Cancel of the exchange
    /// comes after it signed `grant` in `admitting` and sent the Result
    /// (admission.md, 3.2 The approver, "A Cancel after the Result"): it
    /// removes the device, when the device's state in force is still the
    /// one `admitting` gives and this device's log shows that the device
    /// took nothing of it, the checks of "A device in the roster already"
    /// with `admitting` as the earlier grant, decided again under the lock
    /// the removal is signed under. `Mismatch` once the removal is signed,
    /// as for a Cancel before the grant; `AlreadyMember` when the grant
    /// stands: the device is in the roster, and may hold the space. A
    /// person joiner, and a grant at `administer`, are never removed so.
    /// A failure of the store, of its randomness, or a commit of another
    /// process, while the removal is signed, is returned as it is: the
    /// grant stands then too, and the caller learns why. Any other refusal
    /// to sign it, as when this device no longer administers the space, is
    /// `AlreadyMember`.
    pub(crate) async fn cancelled_after_result(
        &self,
        space: EventId,
        grant: &Change,
        admitting: EventId,
    ) -> Error {
        let Some(device) = grant.member.and_then(|member| member.device_id()) else {
            return Error::Class("AlreadyMember");
        };
        let me = self.device_id();
        let removed = self
            .sign_roster_guarded(
                space,
                vec![Change::remove(MemberRef::device(device))],
                |replica| match decide(replica, &me, &device, grant) {
                    Readmission::Evidence(earlier) if earlier == admitting => Ok(()),
                    _ => Err(Error::Class("AlreadyMember")),
                },
            )
            .await;
        match removed {
            Ok(_) => Error::Class("Mismatch"),
            Err(
                error @ (Error::Store(_)
                | Error::StoreFull(_)
                | Error::NoRandomness
                | Error::Conflict),
            ) => error,
            Err(_) => Error::Class("AlreadyMember"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outbox::Acknowledger;
    use crate::{CheckpointPolicy, Device, Options, Storage};
    use frasil_space::{HistoryMode, Level, Via};
    use std::collections::BTreeSet;

    async fn device(key: u8) -> Device {
        let device = Device::open_with(
            Storage::Memory,
            &[key; 32],
            Options::new().loopback().never_restored(),
        )
        .await
        .unwrap();
        // Each test proposes a checkpoint and forgets when it means to.
        device
            .engine()
            .set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
        device
    }

    /// Carries `space`'s events, and the objects they name, from `from`
    /// to `to`, by hand.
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

    /// A note `device` writes in `space`.
    async fn note(device: &Device, space: EventId, text: &str) {
        let held = device.space(crate::SpaceId::of(space)).await.unwrap();
        let note = held.create_document().unwrap();
        note.edit(|doc| doc.get_text("body").insert(0, text))
            .await
            .unwrap();
    }

    /// The events `device` signed in `space`, in its own log.
    async fn chain(device: &Device, space: EventId) -> Vec<EventId> {
        let id = device.engine().device_id();
        device
            .engine()
            .read(&space, |replica| replica.log().unwrap().chain(&id))
            .await
            .unwrap()
    }

    /// The height of `event` in `device`'s log of `space`.
    async fn height(device: &Device, space: EventId, event: EventId) -> u64 {
        device
            .engine()
            .read(&space, |replica| replica.log().unwrap().height(event))
            .await
            .unwrap()
            .unwrap()
    }

    fn write_grant(member: &Device) -> Change {
        Change::grant_device(
            member.engine().public_keys().clone(),
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
    }

    /// `host` grants `member` write in a new space, by a code exchange;
    /// the space and the grant.
    async fn granted(host: &Device, member: &Device) -> (EventId, EventId) {
        let space = host.engine().create_space().await.unwrap();
        let grant = host
            .engine()
            .sign_roster(space, vec![write_grant(member)])
            .await
            .unwrap();
        (space, grant)
    }

    /// The evidence test at `host` for `member`'s grant `grant`.
    async fn shows(host: &Device, member: &Device, space: EventId, grant: EventId) -> bool {
        let id = member.engine().device_id();
        host.engine()
            .read(&space, |replica| took_nothing(replica, &id, grant))
            .await
            .unwrap()
    }

    /// The decision at `host` for `member` on `offer`.
    async fn decided(
        host: &Device,
        member: &Device,
        space: EventId,
        offer: &Change,
    ) -> Readmission {
        let me = host.engine().device_id();
        let id = member.engine().device_id();
        host.engine()
            .read(&space, |replica| decide(replica, &me, &id, offer))
            .await
            .unwrap()
    }

    /// The roster of `space` at `host`.
    async fn roster(host: &Device, space: EventId) -> frasil_space::Roster {
        host.engine()
            .read(&space, |replica| replica.roster().clone())
            .await
            .unwrap()
    }

    /// `host`, the space's only administrator, signs a checkpoint, which
    /// is in effect at once, and forgets what came before it when `forget`
    /// says so.
    async fn checkpoint(host: &Device, space: EventId, forget: bool) {
        let engine = host.engine();
        engine.propose_checkpoint(space).await.unwrap();
        if forget {
            let pending = engine.outbox(&space).await;
            engine
                .acknowledge(space, Acknowledger::Peer([1; 32]), &pending)
                .await
                .unwrap();
            assert!(engine.forget_before_checkpoint(space).await.unwrap() > 0);
        }
    }

    #[tokio::test]
    async fn a_device_with_no_event_took_nothing() {
        let (host, member) = (device(1).await, device(2).await);
        let (space, grant) = granted(&host, &member).await;
        assert!(shows(&host, &member, space, grant).await);
        assert_eq!(
            decided(&host, &member, space, &write_grant(&member)).await,
            Readmission::Evidence(grant)
        );
    }

    /// Events of an earlier membership, removed before this grant, do not
    /// have the grant in their past.
    #[tokio::test]
    async fn events_before_the_grant_only_show_nothing_taken() {
        let (host, member) = (device(3).await, device(4).await);
        let (space, first) = granted(&host, &member).await;
        carry(&host, &member, space).await;
        note(&member, space, "before").await;
        carry(&member, &host, space).await;
        let id = member.engine().device_id();
        host.engine()
            .sign_roster(space, vec![Change::remove(MemberRef::device(id))])
            .await
            .unwrap();
        let grant = host
            .engine()
            .sign_roster(space, vec![write_grant(&member)])
            .await
            .unwrap();
        assert_ne!(first, grant);
        assert!(shows(&host, &member, space, grant).await);
    }

    #[tokio::test]
    async fn an_event_after_the_grant_shows_the_grant_taken() {
        let (host, member) = (device(5).await, device(6).await);
        let (space, grant) = granted(&host, &member).await;
        carry(&host, &member, space).await;
        note(&member, space, "after").await;
        carry(&member, &host, space).await;
        assert!(!shows(&host, &member, space, grant).await);
        assert_eq!(
            decided(&host, &member, space, &write_grant(&member)).await,
            Readmission::AlreadyMember
        );
    }

    /// An event of the device above the grant that the host has not
    /// accepted in full, as one held, shows nothing either way.
    #[tokio::test]
    async fn an_event_not_accepted_in_full_leaves_it_unshown() {
        let (host, member) = (device(7).await, device(8).await);
        let (space, grant) = granted(&host, &member).await;
        carry(&host, &member, space).await;
        note(&member, space, "held").await;
        carry(&member, &host, space).await;
        let id = member.engine().device_id();
        {
            let mut state = host.engine().lock().await;
            let replica = state.replicas.get_mut(&space).unwrap();
            for event in replica.log().unwrap().chain(&id) {
                replica.hold_status(&event);
            }
        }
        assert!(!shows(&host, &member, space, grant).await);
    }

    /// The device's latest event arrives without its parent: it is pending,
    /// and the host cannot tell what it has in its past.
    #[tokio::test]
    async fn a_pending_event_leaves_it_unshown() {
        let (host, member) = (device(9).await, device(10).await);
        let (space, grant) = granted(&host, &member).await;
        carry(&host, &member, space).await;
        note(&member, space, "one").await;
        note(&member, space, "two").await;
        let latest = *chain(&member, space).await.last().unwrap();
        let signed: Vec<Vec<u8>> = member
            .engine()
            .events(&space)
            .await
            .into_iter()
            .filter(|signed| frasil_events::decode(signed).is_ok_and(|e| e.id() == latest))
            .collect();
        assert_eq!(signed.len(), 1);
        host.engine().ingest(space, signed).await.unwrap();
        assert!(
            host.engine()
                .read(&space, |replica| replica.is_pending(&latest))
                .await
                .unwrap()
        );
        assert!(!shows(&host, &member, space, grant).await);
    }

    fn stub(id: EventId, author: DeviceId, height: u64) -> frasil_units::Stub {
        frasil_units::Stub {
            id,
            author,
            seq: 1,
            height,
            kind: frasil_events::kind::UNIT,
            stream: None,
            cuts: frasil_events::Cuts::NONE,
        }
    }

    /// A stub of the device's event: above the grant, its past is not
    /// known; at or below it, it cannot have the grant in its past.
    #[tokio::test]
    async fn a_stub_of_the_device_above_the_grant_leaves_it_unshown() {
        for above in [true, false] {
            let (host, member) = (device(11).await, device(12).await);
            let (space, grant) = granted(&host, &member).await;
            let id = member.engine().device_id();
            {
                let mut state = host.engine().lock().await;
                let replica = state.replicas.get_mut(&space).unwrap();
                let floor = replica.log().unwrap().height(grant).unwrap();
                assert!(floor > 0);
                let height = if above { floor + 1 } else { floor };
                replica.set_base(Vec::new(), vec![stub(EventId([0xab; 32]), id, height)]);
            }
            assert_eq!(shows(&host, &member, space, grant).await, !above);
        }
    }

    /// A stub of another device's event above the grant, where no event
    /// of the device lies above the grant, leaves nothing to walk.
    #[tokio::test]
    async fn a_stub_above_the_grant_with_no_event_of_the_device_above_it_shows_nothing_taken() {
        let (host, member) = (device(13).await, device(14).await);
        let (space, grant) = granted(&host, &member).await;
        {
            let mut state = host.engine().lock().await;
            let replica = state.replicas.get_mut(&space).unwrap();
            let floor = replica.log().unwrap().height(grant).unwrap();
            replica.set_base(
                Vec::new(),
                vec![stub(EventId([0xcd; 32]), DeviceId([0xee; 32]), floor + 1)],
            );
        }
        assert!(shows(&host, &member, space, grant).await);
    }

    /// The walk from the device's events above the grant meets a parent
    /// the host holds only as a stub: above the grant's height, what lies
    /// before it is not known; at or below it, it cannot have the grant in
    /// its past.
    #[tokio::test]
    async fn a_walk_that_meets_a_stub_above_the_grant_shows_nothing() {
        for above in [true, false] {
            let (host, member) = (device(15).await, device(16).await);
            let (space, _) = granted(&host, &member).await;
            carry(&host, &member, space).await;
            // The host's own event, concurrent with the member's below.
            note(&host, space, "host").await;
            let mark = *chain(&host, space).await.last().unwrap();
            note(&member, space, "one").await;
            note(&member, space, "two").await;
            let events = chain(&member, space).await;
            let (first, latest) = (events[events.len() - 2], *events.last().unwrap());
            let floor = height(&host, space, mark).await;
            let signed: Vec<Vec<u8>> = member
                .engine()
                .events(&space)
                .await
                .into_iter()
                .filter(|signed| frasil_events::decode(signed).is_ok_and(|e| e.id() == latest))
                .collect();
            host.engine().ingest(space, signed).await.unwrap();
            let id = member.engine().device_id();
            let walked = {
                let mut state = host.engine().lock().await;
                let replica = state.replicas.get_mut(&space).unwrap();
                let held = if above { floor + 1 } else { floor };
                replica.set_base(Vec::new(), vec![stub(first, id, held)]);
                assert!(replica.log().unwrap().contains(latest));
                assert!(replica.log().unwrap().height(latest).unwrap() > floor);
                replica.past_avoids(vec![latest], mark, floor)
            };
            assert_eq!(walked, !above);
        }
    }

    /// A grant whose event the host does not hold, as one it dropped
    /// below a checkpoint.
    #[tokio::test]
    async fn a_grant_not_held_leaves_it_unshown() {
        let (host, member) = (device(17).await, device(18).await);
        let (space, _) = granted(&host, &member).await;
        assert!(!shows(&host, &member, space, EventId([0x42; 32])).await);
    }

    /// The bound counts the device's events above the grant only: 64 of
    /// them are looked at, 65 are not shown to hold nothing. Here the
    /// "grant" is a host event concurrent with the member's, so that the
    /// member's events are above it and do not have it in their past.
    #[tokio::test]
    async fn the_look_covers_64_events_above_the_grant() {
        let (host, member) = (device(19).await, device(20).await);
        let (space, _) = granted(&host, &member).await;
        carry(&host, &member, space).await;
        note(&host, space, "host").await;
        let mark = *chain(&host, space).await.last().unwrap();
        let floor = height(&host, space, mark).await;
        let held = member.space(crate::SpaceId::of(space)).await.unwrap();
        let document = held.create_document().unwrap();
        let mut step = 0;
        let above = |member: &Device| {
            let member = member.clone();
            async move {
                let mut count = 0;
                for event in chain(&member, space).await {
                    if height(&member, space, event).await > floor {
                        count += 1;
                    }
                }
                count
            }
        };
        while above(&member).await < CHAIN_STEPS {
            document
                .edit(|doc| doc.get_text("body").insert(0, &step.to_string()))
                .await
                .unwrap();
            step += 1;
        }
        assert_eq!(above(&member).await, CHAIN_STEPS);
        carry(&member, &host, space).await;
        assert!(shows(&host, &member, space, mark).await, "64 above");
        document
            .edit(|doc| doc.get_text("body").insert(0, "one more"))
            .await
            .unwrap();
        assert_eq!(above(&member).await, CHAIN_STEPS + 1);
        carry(&member, &host, space).await;
        assert!(!shows(&host, &member, space, mark).await, "65 above");
    }

    /// More than 64 events of an earlier membership, all below the grant,
    /// are not looked at: the device is admitted again.
    #[tokio::test]
    async fn a_long_chain_below_the_grant_is_not_looked_at() {
        let (host, member) = (device(21).await, device(22).await);
        let (space, _) = granted(&host, &member).await;
        carry(&host, &member, space).await;
        let held = member.space(crate::SpaceId::of(space)).await.unwrap();
        let document = held.create_document().unwrap();
        for step in 0..=CHAIN_STEPS {
            document
                .edit(|doc| doc.get_text("body").insert(0, &step.to_string()))
                .await
                .unwrap();
        }
        carry(&member, &host, space).await;
        let id = member.engine().device_id();
        let held = host
            .engine()
            .read(&space, |replica| replica.log().unwrap().chain(&id).len())
            .await
            .unwrap();
        assert!(held > CHAIN_STEPS, "{held}");
        host.engine()
            .sign_roster(space, vec![Change::remove(MemberRef::device(id))])
            .await
            .unwrap();
        let grant = host
            .engine()
            .sign_roster(space, vec![write_grant(&member)])
            .await
            .unwrap();
        assert!(shows(&host, &member, space, grant).await);
        assert_eq!(
            decided(&host, &member, space, &write_grant(&member)).await,
            Readmission::Evidence(grant)
        );
    }

    /// A device that wrote, and whose events reached the host, before an
    /// administrator signed a checkpoint, and wrote nothing after: its
    /// state is the checkpoint record's, which nothing after the
    /// checkpoint can show it took nothing of. It is refused, and nothing
    /// is signed.
    #[tokio::test]
    async fn a_grant_a_checkpoint_record_stands_for_is_refused() {
        let (host, member) = (device(23).await, device(24).await);
        let (space, grant) = granted(&host, &member).await;
        carry(&host, &member, space).await;
        for step in 0..10 {
            note(&member, space, &step.to_string()).await;
        }
        carry(&member, &host, space).await;
        assert_eq!(
            decided(&host, &member, space, &write_grant(&member)).await,
            Readmission::AlreadyMember,
            "it has acted"
        );
        checkpoint(&host, space, false).await;
        let id = member.engine().device_id();
        let state = host
            .engine()
            .read(&space, |replica| {
                replica.roster().state(&MemberRef::device(id)).cloned()
            })
            .await
            .unwrap()
            .unwrap();
        assert!(!state.grants.contains(&grant), "the record's state");
        assert_eq!(state.seniority.grant, grant);
        assert_eq!(
            decided(&host, &member, space, &write_grant(&member)).await,
            Readmission::AlreadyMember
        );
        let before = roster(&host, space).await;
        assert_eq!(
            host.engine()
                .sign_code_grant(space, write_grant(&member), || Ok(()))
                .await
                .err(),
            Some(Error::Class("AlreadyMember"))
        );
        assert_eq!(roster(&host, space).await, before);
    }

    /// Roster events before the checkpoint `host` signs next, so that
    /// forgetting drops events, one of them cited by no event it keeps: a
    /// grant of another device, then a change of its level.
    async fn roster_history(host: &Device, space: EventId) {
        let other = device(40).await;
        host.engine()
            .sign_roster(space, vec![write_grant(&other)])
            .await
            .unwrap();
        let id = other.engine().device_id();
        host.engine()
            .sign_roster(
                space,
                vec![Change::set_level(MemberRef::device(id), Level::Read)],
            )
            .await
            .unwrap();
    }

    /// Whether `host` dropped, in forgetting, an event whose height it did
    /// not keep.
    async fn dropped_without_height(host: &Device, space: EventId) -> bool {
        host.engine()
            .read(&space, |replica| {
                let log = replica.log().unwrap();
                log.dropped_ids()
                    .any(|dropped| log.dropped_height(dropped).is_none())
            })
            .await
            .unwrap()
    }

    /// Carries the events `from` signed in `space` to `to`.
    async fn carry_own(from: &Device, to: &Device, space: EventId) {
        let id = from.engine().device_id();
        let own: Vec<Vec<u8>> = from
            .engine()
            .events(&space)
            .await
            .into_iter()
            .filter(|signed| frasil_events::decode(signed).is_ok_and(|e| *e.author() == id))
            .collect();
        to.engine().ingest(space, own).await.unwrap();
    }

    /// A host that forgot what came before its checkpoint, and then
    /// granted a device that took nothing: the device is removed and
    /// granted again.
    #[tokio::test]
    async fn a_host_that_forgot_admits_again_a_device_granted_after_the_checkpoint() {
        let (host, member) = (device(25).await, device(26).await);
        let space = host.engine().create_space().await.unwrap();
        note(&host, space, "before").await;
        roster_history(&host, space).await;
        checkpoint(&host, space, true).await;
        assert!(dropped_without_height(&host, space).await);
        let grant = host
            .engine()
            .sign_roster(space, vec![write_grant(&member)])
            .await
            .unwrap();
        assert!(shows(&host, &member, space, grant).await);
        assert_eq!(
            decided(&host, &member, space, &write_grant(&member)).await,
            Readmission::Evidence(grant)
        );
        let (again, _) = host
            .engine()
            .sign_code_grant(space, write_grant(&member), || Ok(()))
            .await
            .unwrap();
        let id = member.engine().device_id();
        let state = roster(&host, space)
            .await
            .state(&MemberRef::device(id))
            .cloned()
            .unwrap();
        assert_eq!(state.grants, BTreeSet::from([again]));
    }

    /// A host that forgot, and a device granted after the checkpoint that
    /// took its grant and wrote: the walk from its event finds the grant,
    /// and the device is refused.
    #[tokio::test]
    async fn a_host_that_forgot_refuses_a_device_that_wrote_after_its_grant() {
        let (host, member) = (device(27).await, device(28).await);
        let space = host.engine().create_space().await.unwrap();
        note(&host, space, "before").await;
        roster_history(&host, space).await;
        host.engine().propose_checkpoint(space).await.unwrap();
        let grant = host
            .engine()
            .sign_roster(space, vec![write_grant(&member)])
            .await
            .unwrap();
        carry(&host, &member, space).await;
        let engine = host.engine();
        let pending = engine.outbox(&space).await;
        engine
            .acknowledge(space, Acknowledger::Peer([1; 32]), &pending)
            .await
            .unwrap();
        assert!(engine.forget_before_checkpoint(space).await.unwrap() > 0);
        assert!(dropped_without_height(&host, space).await);
        assert!(shows(&host, &member, space, grant).await);
        note(&member, space, "mine").await;
        carry_own(&member, &host, space).await;
        assert!(!shows(&host, &member, space, grant).await);
        assert_eq!(
            decided(&host, &member, space, &write_grant(&member)).await,
            Readmission::AlreadyMember
        );
    }

    /// The offer must give what the earlier grant gives: another level, or
    /// a guest's grant for a member's, is refused, and so is a grant a
    /// later change of level stands on.
    #[tokio::test]
    async fn an_offer_unlike_the_grant_is_refused() {
        let (host, member) = (device(27).await, device(28).await);
        let (space, _) = granted(&host, &member).await;
        let mut read = write_grant(&member);
        read.level = Some(Level::Read);
        assert_eq!(
            decided(&host, &member, space, &read).await,
            Readmission::AlreadyMember
        );
        let mut labelled = write_grant(&member);
        labelled.label = Some("another".into());
        assert_eq!(
            decided(&host, &member, space, &labelled).await,
            Readmission::AlreadyMember
        );
        let mut guest = write_grant(&member);
        guest.session = Some([7; 16]);
        assert_eq!(
            decided(&host, &member, space, &guest).await,
            Readmission::AlreadyMember
        );
        let id = member.engine().device_id();
        host.engine()
            .sign_roster(
                space,
                vec![Change::set_level(MemberRef::device(id), Level::Write)],
            )
            .await
            .unwrap();
        assert_eq!(
            decided(&host, &member, space, &write_grant(&member)).await,
            Readmission::AlreadyMember,
            "a change stands on the grant"
        );
    }

    /// A grant that did not come from a code exchange is refused.
    #[tokio::test]
    async fn a_grant_by_another_route_is_refused() {
        let (host, member) = (device(29).await, device(30).await);
        let space = host.engine().create_space().await.unwrap();
        let mut grant = write_grant(&member);
        grant.via = Some(Via::Lookup);
        host.engine().sign_roster(space, vec![grant]).await.unwrap();
        assert_eq!(
            decided(&host, &member, space, &write_grant(&member)).await,
            Readmission::AlreadyMember
        );
    }

    /// The decision is made again under the lock the removal is signed
    /// under: a view that changed since, here one where the device has
    /// acted, signs nothing.
    #[tokio::test]
    async fn a_removal_whose_decision_no_longer_holds_is_not_signed() {
        let (host, member) = (device(31).await, device(32).await);
        let (space, grant) = granted(&host, &member).await;
        let offer = write_grant(&member);
        assert_eq!(
            decided(&host, &member, space, &offer).await,
            Readmission::Evidence(grant)
        );
        carry(&host, &member, space).await;
        note(&member, space, "meanwhile").await;
        carry(&member, &host, space).await;
        let before = roster(&host, space).await;
        let me = host.engine().device_id();
        let id = member.engine().device_id();
        let refused = host
            .engine()
            .sign_roster_guarded(
                space,
                vec![Change::remove(MemberRef::device(id))],
                |replica| match decide(replica, &me, &id, &offer) {
                    Readmission::Evidence(_) => Ok(()),
                    _ => Err(Error::Class("AlreadyMember")),
                },
            )
            .await;
        assert_eq!(refused.err(), Some(Error::Class("AlreadyMember")));
        let after = roster(&host, space).await;
        assert_eq!(after, before);
        assert!(
            after
                .state(&MemberRef::device(id))
                .unwrap()
                .grants
                .contains(&grant)
        );
    }

    /// The approver's own keys revealed by a joiner: refused before
    /// anything is read or signed.
    #[tokio::test]
    async fn the_approvers_own_device_is_refused() {
        let host = device(33).await;
        let space = host.engine().create_space().await.unwrap();
        let before = roster(&host, space).await;
        let own = Change::grant_device(
            host.engine().public_keys().clone(),
            Level::Write,
            HistoryMode::FromNowOn,
            Via::Code,
        );
        #[cfg(feature = "iroh")]
        assert_eq!(
            host.engine().check_code_grant(space, &own).await.err(),
            Some(Error::Class("SelfGrant"))
        );
        assert_eq!(
            host.engine()
                .sign_code_grant(space, own, || Ok(()))
                .await
                .err(),
            Some(Error::Class("SelfGrant"))
        );
        assert_eq!(roster(&host, space).await, before);
    }

    /// A joiner that cancelled after the Result, and took nothing of its
    /// grant: the grant is removed, and the approver ends with `Mismatch`.
    #[tokio::test]
    async fn a_grant_cancelled_after_the_result_is_removed_when_nothing_was_taken() {
        let host = device(41).await;
        let member = device(42).await;
        let (space, grant) = granted(&host, &member).await;
        let ended = host
            .engine()
            .cancelled_after_result(space, &write_grant(&member), grant)
            .await;
        assert_eq!(ended, Error::Class("Mismatch"));
        let id = MemberRef::device(member.engine().device_id());
        assert!(!roster(&host, space).await.is_in(&id), "removed");
    }

    /// A joiner whose event the approver holds above its grant has acted
    /// on it: the grant stands, and the approver ends with
    /// `AlreadyMember`.
    #[tokio::test]
    async fn a_grant_cancelled_after_the_result_stands_once_the_device_wrote() {
        let host = device(43).await;
        let member = device(44).await;
        let (space, grant) = granted(&host, &member).await;
        carry(&host, &member, space).await;
        note(&member, space, "taken").await;
        carry(&member, &host, space).await;
        let ended = host
            .engine()
            .cancelled_after_result(space, &write_grant(&member), grant)
            .await;
        assert_eq!(ended, Error::Class("AlreadyMember"));
        let id = MemberRef::device(member.engine().device_id());
        assert!(roster(&host, space).await.is_in(&id), "the grant stands");
    }

    /// A grant changed since it was signed, or another grant than the
    /// exchange's, is not removed.
    #[tokio::test]
    async fn only_the_exchanges_own_grant_untouched_is_removed() {
        let host = device(45).await;
        let member = device(46).await;
        let (space, grant) = granted(&host, &member).await;
        let id = MemberRef::device(member.engine().device_id());
        let other = EventId([9; 32]);
        assert_eq!(
            host.engine()
                .cancelled_after_result(space, &write_grant(&member), other)
                .await,
            Error::Class("AlreadyMember")
        );
        host.engine()
            .sign_roster(space, vec![Change::set_level(id, Level::Read)])
            .await
            .unwrap();
        assert_eq!(
            host.engine()
                .cancelled_after_result(space, &write_grant(&member), grant)
                .await,
            Error::Class("AlreadyMember")
        );
        assert!(roster(&host, space).await.is_in(&id), "the grant stands");
    }
}
