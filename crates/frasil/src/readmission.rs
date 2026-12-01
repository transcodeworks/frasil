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
//! what the offer gives and the approver's log shows that the device took
//! nothing of it. In every other case it signs nothing.

use crate::device::Engine;
use crate::error::{Error, Result};
use crate::replica::Replica;
use crate::writer::WrapOf;
use frasil_crypto::device::DeviceId;
use frasil_events::EventId;
use frasil_space::{Change, HistoryMode, Level, MemberRef, MemberState, Via};
use std::collections::{BTreeMap, BTreeSet};

/// How many events of the device's chain the approver looks at, newest
/// first; a chain longer than this is not shown to hold nothing.
const CHAIN_STEPS: usize = 64;

/// What the approver signs for a device joiner the code authenticated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Readmission {
    /// The roster does not grant the device directly: the grant alone.
    Grant,
    /// The device holds one grant, from a code exchange, that gives what
    /// the offer gives, and took nothing of it: its removal, then the
    /// grant.
    Again,
    /// Anything else: nothing.
    Refuse,
}

/// The decision of admission.md, 3.2 The approver, "A device in the roster
/// already", at the approver's current view.
fn readmission(replica: &Replica, device: &DeviceId, grant: &Change) -> Readmission {
    let Some(state) = replica.roster().state(&MemberRef::device(*device)) else {
        return Readmission::Grant;
    };
    match granted_alike(state, grant) {
        Some(earlier) if took_nothing(replica, device, earlier) => Readmission::Again,
        _ => Readmission::Refuse,
    }
}

/// The device's one grant in force, when its state is that grant's alone
/// (no later change of it), it came from a code exchange, it is below
/// `administer`, and it gives what `grant` gives: the same level, history,
/// capabilities, label and kind. A guest's session, and the `expires_at`
/// that comes with it, may differ.
fn granted_alike(state: &MemberState, grant: &Change) -> Option<EventId> {
    let mut grants = state.grants.iter().copied();
    let (Some(earlier), None) = (grants.next(), grants.next()) else {
        return None;
    };
    let capabilities: BTreeSet<_> = grant.capabilities.iter().flatten().cloned().collect();
    let alike = state.source.1 == earlier
        && state.via == Via::Code
        && state.level < Level::Administer
        && grant.level == Some(state.level)
        && grant.history.unwrap_or(HistoryMode::FromNowOn) == state.history
        && capabilities == state.capabilities
        && grant.label == state.label
        && grant.replaces == state.replaces
        && match (state.session, grant.session) {
            (None, None) => grant.expires_at == state.expires_at,
            (Some(_), Some(_)) => true,
            _ => false,
        };
    alike.then_some(earlier)
}

/// Whether the replica shows that `device` took nothing of `grant`: the
/// replica holds the grant's event, is no partial replica, and of the
/// device's chain holds either nothing or only events it placed and
/// accepted in full (events.md, "Accepted in full, and what is cited"),
/// none of them with the grant in its past, at most [`CHAIN_STEPS`] of
/// them. A stub, a witness, a pending or held event of the device, or a
/// stub or dropped event above the grant, where a walk of the past stops,
/// leaves it unshown.
fn took_nothing(replica: &Replica, device: &DeviceId, grant: EventId) -> bool {
    let Some(log) = replica.log() else {
        return false;
    };
    let Some(floor) = log.height(grant).filter(|_| log.contains(grant)) else {
        return false;
    };
    if replica.is_partial() || replica.holds_unplaced_by(device) || replica.past_cut_above(floor) {
        return false;
    }
    let mut chain = log.chain_rev(device);
    for _ in 0..CHAIN_STEPS {
        let Some(event) = chain.next() else {
            return true;
        };
        if !replica.accepted(&event) || log.precedes(grant, event) {
            return false;
        }
    }
    chain.next().is_none()
}

impl Engine {
    /// Signs `grant`, the grant of a joiner the code authenticated, as
    /// step 15 of admission.md, 3.2 The approver says, with "A device in
    /// the roster already": for a device the roster grants directly, when
    /// that grant gives what `grant` gives and the device took nothing of
    /// it, a removal of the device in one roster event, then the grant in
    /// another that follows it. Returns the event that grants the joiner,
    /// and each recipient's wrap in it.
    ///
    /// # Errors
    ///
    /// `SelfGrant` for this device, with nothing read; `AlreadyMember` for
    /// any other device the roster grants directly: nothing is signed.
    /// Otherwise as [`Engine::sign_roster`].
    pub(crate) async fn sign_code_grant(
        &self,
        space: EventId,
        grant: Change,
    ) -> Result<(EventId, BTreeMap<DeviceId, WrapOf>)> {
        let Some(device) = grant.member.and_then(|member| member.device_id()) else {
            return self.sign_roster_with(space, vec![grant]).await;
        };
        if device == self.device_id() {
            return Err(Error::Class("SelfGrant"));
        }
        let decision = self
            .read(&space, |replica| readmission(replica, &device, &grant))
            .await?;
        match decision {
            Readmission::Grant => return self.sign_roster_with(space, vec![grant]).await,
            Readmission::Refuse => return Err(Error::Class("AlreadyMember")),
            Readmission::Again => {}
        }
        // The decision again, under the lock the removal is signed under.
        let member = MemberRef::device(device);
        self.sign_roster_guarded(
            space,
            vec![Change::remove(member)],
            |replica| match readmission(replica, &device, &grant) {
                Readmission::Again => Ok(()),
                _ => Err(Error::Class("AlreadyMember")),
            },
        )
        .await?;
        self.sign_roster_guarded(space, vec![grant], |replica| {
            if replica.roster().is_in(&member) {
                Err(Error::Class("AlreadyMember"))
            } else {
                Ok(())
            }
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Device, Options, Storage};
    use frasil_space::Change;

    async fn device(key: u8) -> Device {
        Device::open_with(
            Storage::Memory,
            &[key; 32],
            Options::new().loopback().never_restored(),
        )
        .await
        .unwrap()
    }

    /// Carries `space`'s events from `from` to `to`, by hand.
    async fn carry(from: &Device, to: &Device, space: EventId) {
        to.engine().follow(space).await;
        to.engine()
            .ingest(space, from.engine().events(&space).await)
            .await
            .unwrap();
    }

    /// A note `device` writes in `space`.
    async fn note(device: &Device, space: EventId, text: &str) {
        let held = device.space(crate::SpaceId::of(space)).await.unwrap();
        let note = held.create_document().unwrap();
        note.edit(|doc| doc.get_text("body").insert(0, text))
            .await
            .unwrap();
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
        let id = member.engine().device_id();
        host.engine()
            .read(&space, |replica| readmission(replica, &id, offer))
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn a_device_with_no_event_took_nothing() {
        let (host, member) = (device(1).await, device(2).await);
        let (space, grant) = granted(&host, &member).await;
        assert!(shows(&host, &member, space, grant).await);
        assert_eq!(
            decided(&host, &member, space, &write_grant(&member)).await,
            Readmission::Again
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
            Readmission::Refuse
        );
    }

    /// An event of the device the host has not accepted in full, as one
    /// held, shows nothing either way.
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
        let id = member.engine().device_id();
        let latest = member
            .engine()
            .read(&space, |replica| {
                replica.log().unwrap().latest(&id).unwrap()
            })
            .await
            .unwrap();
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

    /// A stub of the device's event, as a snapshot's base holds, at the
    /// head of its chain.
    #[tokio::test]
    async fn a_stub_of_the_device_leaves_it_unshown() {
        let (host, member) = (device(11).await, device(12).await);
        let (space, grant) = granted(&host, &member).await;
        let id = member.engine().device_id();
        let floor = {
            let mut state = host.engine().lock().await;
            let replica = state.replicas.get_mut(&space).unwrap();
            let floor = replica.log().unwrap().height(grant).unwrap();
            replica.set_base(
                Vec::new(),
                vec![frasil_units::Stub {
                    id: EventId([0xab; 32]),
                    author: id,
                    seq: 1,
                    height: floor + 1,
                    kind: frasil_events::kind::UNIT,
                    stream: None,
                    cuts: frasil_events::Cuts::NONE,
                }],
            );
            floor
        };
        assert!(floor > 0);
        assert!(!shows(&host, &member, space, grant).await);
    }

    /// A stub of another device's event above the grant: a walk from the
    /// device's events down to the grant could stop there.
    #[tokio::test]
    async fn a_stub_above_the_grant_leaves_it_unshown() {
        let (host, member) = (device(13).await, device(14).await);
        let (space, grant) = granted(&host, &member).await;
        {
            let mut state = host.engine().lock().await;
            let replica = state.replicas.get_mut(&space).unwrap();
            let floor = replica.log().unwrap().height(grant).unwrap();
            replica.set_base(
                Vec::new(),
                vec![frasil_units::Stub {
                    id: EventId([0xcd; 32]),
                    author: DeviceId([0xee; 32]),
                    seq: 1,
                    height: floor + 1,
                    kind: frasil_events::kind::UNIT,
                    stream: None,
                    cuts: frasil_events::Cuts::NONE,
                }],
            );
        }
        assert!(!shows(&host, &member, space, grant).await);
    }

    /// A grant whose event the host does not hold, as one it dropped
    /// below a checkpoint.
    #[tokio::test]
    async fn a_grant_not_held_leaves_it_unshown() {
        let (host, member) = (device(15).await, device(16).await);
        let (space, _) = granted(&host, &member).await;
        assert!(!shows(&host, &member, space, EventId([0x42; 32])).await);
    }

    /// More events of the device than the look covers, all before the
    /// grant: the chain is not shown to hold nothing.
    #[tokio::test]
    async fn a_chain_longer_than_the_look_leaves_it_unshown() {
        let (host, member) = (device(17).await, device(18).await);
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
        let length = host
            .engine()
            .read(&space, |replica| replica.log().unwrap().chain(&id).len())
            .await
            .unwrap();
        assert!(length > CHAIN_STEPS, "{length}");
        host.engine()
            .sign_roster(space, vec![Change::remove(MemberRef::device(id))])
            .await
            .unwrap();
        let grant = host
            .engine()
            .sign_roster(space, vec![write_grant(&member)])
            .await
            .unwrap();
        assert!(!shows(&host, &member, space, grant).await);
    }

    /// The offer must give what the earlier grant gives: another level, or
    /// a guest's grant for a member's, is refused, and so is a grant a
    /// later change of level stands on.
    #[tokio::test]
    async fn an_offer_unlike_the_grant_is_refused() {
        let (host, member) = (device(19).await, device(20).await);
        let (space, _) = granted(&host, &member).await;
        let mut read = write_grant(&member);
        read.level = Some(Level::Read);
        assert_eq!(
            decided(&host, &member, space, &read).await,
            Readmission::Refuse
        );
        let mut labelled = write_grant(&member);
        labelled.label = Some("another".into());
        assert_eq!(
            decided(&host, &member, space, &labelled).await,
            Readmission::Refuse
        );
        let mut guest = write_grant(&member);
        guest.session = Some([7; 16]);
        assert_eq!(
            decided(&host, &member, space, &guest).await,
            Readmission::Refuse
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
            Readmission::Refuse,
            "a change stands on the grant"
        );
    }

    /// A grant that did not come from a code exchange is refused.
    #[tokio::test]
    async fn a_grant_by_another_route_is_refused() {
        let (host, member) = (device(21).await, device(22).await);
        let space = host.engine().create_space().await.unwrap();
        let mut grant = write_grant(&member);
        grant.via = Some(Via::Lookup);
        host.engine().sign_roster(space, vec![grant]).await.unwrap();
        assert_eq!(
            decided(&host, &member, space, &write_grant(&member)).await,
            Readmission::Refuse
        );
    }

    /// The decision is made again under the lock the removal is signed
    /// under: a view that changed since, here one where the device has
    /// acted, signs nothing.
    #[tokio::test]
    async fn a_removal_whose_decision_no_longer_holds_is_not_signed() {
        let (host, member) = (device(25).await, device(26).await);
        let (space, grant) = granted(&host, &member).await;
        let offer = write_grant(&member);
        assert_eq!(
            decided(&host, &member, space, &offer).await,
            Readmission::Again
        );
        carry(&host, &member, space).await;
        note(&member, space, "meanwhile").await;
        carry(&member, &host, space).await;
        let before = host
            .engine()
            .read(&space, |replica| replica.roster().clone())
            .await
            .unwrap();
        let id = member.engine().device_id();
        let refused = host
            .engine()
            .sign_roster_guarded(
                space,
                vec![Change::remove(MemberRef::device(id))],
                |replica| match readmission(replica, &id, &offer) {
                    Readmission::Again => Ok(()),
                    _ => Err(Error::Class("AlreadyMember")),
                },
            )
            .await;
        assert_eq!(refused.err(), Some(Error::Class("AlreadyMember")));
        let after = host
            .engine()
            .read(&space, |replica| replica.roster().clone())
            .await
            .unwrap();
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
        let host = device(23).await;
        let space = host.engine().create_space().await.unwrap();
        let roster = host
            .engine()
            .read(&space, |replica| replica.roster().clone())
            .await
            .unwrap();
        let own = Change::grant_device(
            host.engine().public_keys().clone(),
            Level::Write,
            HistoryMode::FromNowOn,
            Via::Code,
        );
        assert_eq!(
            host.engine().sign_code_grant(space, own).await.err(),
            Some(Error::Class("SelfGrant"))
        );
        let after = host
            .engine()
            .read(&space, |replica| replica.roster().clone())
            .await
            .unwrap();
        assert_eq!(after, roster);
    }
}
