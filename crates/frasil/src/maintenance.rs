//! Automatic heals and cascades (keys.md, "Healing", "Cascades", "The rank
//! and the delay").
//!
//! [`Engine::maintain`] runs a space's client policy:
//!
//! - **Responses.** For each space C that the space X grants and whose log
//!   this device holds, X owes a response when no space principal of C's
//!   current grant rotation is in force in X: after a change in C, or when
//!   a response's notice failed. X's writer devices that propagate in X and
//!   in C are the candidates, ranked with the change's event ID as the
//!   trigger. The response rotates, with a grant rotation, when X lost a
//!   device, C healed its grant key or a checkpoint of C took effect, and
//!   breaks when C admitted a member "from now on"; otherwise it only
//!   delivers. Every response names the change in its sealed refs and
//!   carries a notice for C's grant rotation. A candidate stands down only
//!   when a principal of that rotation is in force, so a response whose
//!   notice fails does not stop it. While an event of C that a valid event
//!   of X names is one this device has not judged, it makes no response to
//!   C: the event holds C's principals out of force here, and a device that
//!   judges it answers. A candidate whose only path into X is
//!   through C, and that holds sealed a key change of X it cannot open,
//!   waits for every candidate whose path passes through no granted
//!   space: those answer with a delivery. A checkpoint of C is answered
//!   only by an event of X that rotates and names it, or by a grant of C,
//!   once X's current state is sealed to no principal from before it; a
//!   key event that only delivers answers none.
//! - **Grants that do not count.** Only a grant that counts carries keys
//!   (roster.md, 3.3): over one on a cycle, past the depth, or to a space
//!   whose roster this device lacks, X owes no response and waits for
//!   nothing in C, and no rotation or delivery seals to C. A principal of
//!   C still in force there, sealed to while the grant counted, is retired
//!   once C's grant rotation is another: X rotates, names that rotation,
//!   carries the retired principal's notice, which the names make stale,
//!   and seals nothing to C. X rotates alike while its state is sealed to
//!   a principal of C out of force that stands for a device X does not
//!   reach and C's grant rotation does not stand for: that rotation names
//!   nothing of C and carries no notice for it.
//! - **What X's state is sealed to.** The principals of C that X's
//!   current state was wrapped to, in force now or not, and those in force
//!   (`KeyGraph::sealed_to`). A grant of C that names a key change of C
//!   puts an earlier principal out of force, but the state is still sealed
//!   to its grant key: the change cost X the devices only that principal
//!   stands for, a checkpoint of C is unanswered, and the response
//!   rotates. A grant of C that names no rotation of C, as one signed by
//!   an earlier version may, leaves the earlier principal in force beside
//!   the newer one: the change cost X the devices only the earlier one
//!   stands for all the same.
//! - **Collapses.** A granted space whose grant state holds several
//!   rotations, after two changes beside each other, cannot be noticed, so
//!   no space that grants it responds. A writer of the granted space that
//!   propagates there and could respond in a space granting it collapses
//!   that state with a grant rotation, after its rank delay over the
//!   granted space's writers that propagate, with the state as the
//!   trigger; the granting spaces then respond to the collapse. It does
//!   not when its event would miss a rotation of the state or follow a
//!   checkpoint that waits for votes. When collapses crossed, their
//!   authors come first, and with each collapse since the change the step
//!   doubles and every candidate waits a step more. While the changes
//!   cost a granting space a device, that space makes no heal and no
//!   delivery but to a person's new device, and a device that can make the
//!   collapse writes nothing there, until six collapses have crossed; a
//!   space's own collapse goes on meanwhile, and answers what it owes.
//! - **Heals.** When the heal test fires, every candidate waits its rank
//!   delay, with the healed state's `encode_set` as the trigger, from its
//!   first sight of the test firing; a rotation that follows the healed
//!   state ends the test, and with it the heal.
//!
//! Every rotation this device makes renews its principals: a granted space
//! whose principal in force is not its current grant rotation is noticed
//! again where this device can, so a heal never seals to a principal a
//! change has put out of date.
//!
//! Until X has rotated after a change that cost it a device, or after a
//! checkpoint of C in effect, this device writes no unit to X.
//!
//! - **Further down the chain.** A principal of C stands for the devices
//!   of the principals over counted grants that C's state was sealed to,
//!   down the chain, as well as C's own (keys.md, 3.4 Notices and space
//!   principals): a device that left a space C grants in turn still holds
//!   C's grant seed, so X has lost it once C rotates. When every device
//!   the change cost X is such a device, and the change is no checkpoint
//!   of C, only a device that can make X's response holds back; any other
//!   writes on. The heal test counts C's own devices only.
//!
//! - **The wait below.** C may itself owe a rotation: a response, a
//!   collapse it awaits, or one it waits on in a space it grants in turn.
//!   While the devices C has yet to exclude are devices that X's principal
//!   of C's current grant rotation stands for, X has not been answered: X
//!   owes no response, and a device that knows of it makes no heal in X
//!   and no delivery there but to a person's new device. A device that
//!   could make the awaited rotation below writes nothing to X; any other
//!   device writes on. The wait ends when C rotates.
//!
//! - **Deliveries.** An inside device that derives no current state, such
//!   as a member admitted "from now on" whose break merged with a rotation
//!   concurrent with it, receives that state in a key event that only
//!   delivers, from one writer after its rank delay (keys.md,
//!   "Deliveries"). So does a device that lacks another state its member
//!   is entitled to, a single rotation included: a key change whose author
//!   had not seen an admission or a claim "with history" wraps nothing for
//!   the newcomer, whether it stays current or becomes an input of a
//!   merge. Each such key event wraps its state for every inside device of
//!   every member entitled to it, so that every replica reads whom it
//!   reached (`crate::healing`); where those are more than one event's
//!   wraps, it wraps the state for the devices that lack it alone, which
//!   no replica counts. One maintenance signs at most one such key event,
//!   carrying every other due state that goes to the same devices. It
//!   plans and signs it under one hold of the device lock, so that a
//!   member removed or lowered meanwhile gains nothing; a delivery planned
//!   earlier takes its recipients as the space stands when it is signed
//!   (`Engine::still_inside`).
//!
//! [`Engine::top_up`] hands members admitted "from now on" the body keys
//! of space events and units concurrent with their break (admission.md,
//! "Top-ups").

use crate::device::{Engine, State};
use crate::error::{Error, Result};
use crate::replica::RotationSecrets;
use crate::writer::{self, Sealing, SpaceEventPlan, SpacePrincipal};
use frasil_base::time::{Reading, Timer, lower};
use frasil_crypto::device::DeviceId;
use frasil_events::{EventId, Ref};
use frasil_keys::body::Notice;
use frasil_space::keygraph::rank;
use frasil_space::{Level, MemberType};
use std::collections::{BTreeMap, BTreeSet};

/// A response space X owes to a change: in a space C it grants, or a
/// person's list's revocation of a device X reached through the person.
#[derive(Debug, Clone)]
pub(crate) struct Owed {
    /// C, or the person whose list revoked.
    pub granted: EventId,
    /// C's current grant rotation, which the response notices; or the
    /// revocation.
    pub rotation: EventId,
    /// Whether the change is a list's revocation.
    pub list: bool,
    /// The devices X lost by the change: none for a revocation by a
    /// list that no valid event of X's view names.
    pub lost: Vec<[u8; 32]>,
    /// Whether the response rotates.
    pub rotates: bool,
    /// Whether it breaks: C admitted a member "from now on".
    pub breaks: bool,
    /// Whether it answers a checkpoint of C in effect: the response
    /// rotates, and until X has rotated a device that knows of the
    /// checkpoint writes nothing to X.
    pub checkpoint: bool,
    /// Whether it retires the principals of C in force over a grant that
    /// does not count: it rotates, names C's grant rotation, and seals
    /// nothing to C (keys.md, 3.10 Cascades, "Grants that do not count").
    pub retires: bool,
    /// Whether X lost every device of `lost` only through a principal of
    /// a space C grants in turn, which C's state was sealed to: a device
    /// that left a space further down the chain. Such a change holds back
    /// only the devices that can make the response (keys.md, 3.10
    /// Cascades, "Before the cascade").
    pub below: bool,
    /// X's grant of C, at most `write`.
    pub level: Level,
}

impl Owed {
    /// Whether a device that knows of the change writes nothing to X until
    /// X has rotated (keys.md, 3.10 Cascades, "Before the cascade"): X lost
    /// a device by it, or it is a checkpoint of C in effect.
    fn holds_writing(&self) -> bool {
        !self.lost.is_empty() || self.checkpoint
    }

    /// Whether the change holds back only a device that can make the
    /// response: X lost only devices further down the chain, and it
    /// answers no checkpoint.
    fn binds_candidates_only(&self) -> bool {
        self.below && !self.checkpoint
    }
}

/// What [`Engine::maintain`] signed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Maintained {
    /// A rotation: a heal, a cascaded rotation, or both at once.
    pub rotation: Option<EventId>,
    /// A response that only delivers, a delivery to the devices a
    /// granted person's list added, or a key event that only delivers
    /// states inside devices lack.
    pub delivery: Option<EventId>,
}

/// Devices a granted person's list added that the space has not reached:
/// their `add` is not among the space's list copies.
#[derive(Debug, Clone)]
struct ListAdditions {
    person: [u8; 32],
    level: Level,
    /// The devices, as a delivery names them.
    recipients: Vec<writer::Recipient>,
    /// Their `add`s: each the trigger of the rank delay.
    adds: Vec<EventId>,
}

/// What X's state holds of a space C it grants: the principals of C in
/// force in X, those X's current state is sealed to, in force now or not,
/// and the devices they stand for that X no longer reaches.
struct SealedTo {
    /// The rotations of C whose principals are in force in X.
    in_force: Vec<EventId>,
    /// The rotations of C whose principals X's current state is sealed to,
    /// those in force among them (keys.md, 3.10 Cascades, "What a state is
    /// sealed to").
    sealed: Vec<EventId>,
    /// The devices of the principals in force that X no longer reaches.
    lost_in_force: BTreeSet<[u8; 32]>,
    /// The devices that only a principal out of force, which X's current
    /// state is sealed to, stands for, and that X no longer reaches.
    lost_out_of_force: BTreeSet<[u8; 32]>,
    /// For each principal in force, the devices it stands for that X no
    /// longer reaches.
    lost_by_rotation: BTreeMap<EventId, BTreeSet<[u8; 32]>>,
    /// The devices that the principals of `sealed` stand for only through
    /// a principal of a space C grants in turn, which C's state was sealed
    /// to: none of those rotations' grant holders.
    through: BTreeSet<[u8; 32]>,
}

impl SealedTo {
    /// Whether a principal in force other than `rotation`'s stands for a
    /// device X no longer reaches that `rotation`'s does not stand for: a
    /// grant that named no rotation of C left it in force beside the
    /// newer one, and a response that names `rotation` puts it out of
    /// force.
    fn lost_beside(&self, rotation: &EventId) -> bool {
        let kept = self.lost_by_rotation.get(rotation);
        self.lost_by_rotation.iter().any(|(r, lost)| {
            r != rotation && lost.iter().any(|d| kept.is_none_or(|k| !k.contains(d)))
        })
    }

    /// Whether every device the change cost X is one the principals stand
    /// for only through a space C grants in turn.
    fn below(&self) -> bool {
        let lost = self.lost();
        !lost.is_empty() && lost.is_subset(&self.through)
    }

    /// The devices the change cost X.
    fn lost(&self) -> BTreeSet<[u8; 32]> {
        self.lost_in_force
            .union(&self.lost_out_of_force)
            .copied()
            .collect()
    }
}

/// The principals of `granted` in force in `replica` and those its current
/// state is sealed to, by their rotations, and the devices they stood for
/// that the space no longer reaches. A change in `granted` cost the space a
/// device when a device of a principal its state is sealed to is no longer
/// reached, in force now or not, unless the principal of the grant
/// rotation a response would notice stands for it too: a later grant or
/// delivery that put the earlier principal out of force, or left it in
/// force, wrapped nothing away from it (keys.md, 3.10 Cascades, "What a
/// state is sealed to").
///
/// Over a grant that counts, a principal stands for the devices the
/// principals over counted grants that `granted`'s state was sealed to
/// stand for, down the chain; over one that does not, for `granted`'s own
/// grant holders only (keys.md, 3.4 Notices and space principals).
fn lost_through(
    replica: &crate::replica::Replica,
    other: &crate::replica::Replica,
    granted: EventId,
    reached: &BTreeSet<[u8; 32]>,
) -> SealedTo {
    let in_force: Vec<EventId> = replica
        .principals()
        .iter()
        .filter(|(t, ..)| *t == granted)
        .map(|(_, r, ..)| *r)
        .collect();
    let mut sealed = replica.sealed_to(&granted);
    sealed.extend(in_force.iter().copied());
    sealed.sort_unstable();
    sealed.dedup();
    let deep = replica.counts_grant(&granted);
    let holders = |rotations: &mut dyn Iterator<Item = &EventId>| {
        let mut out: BTreeSet<[u8; 32]> = BTreeSet::new();
        if let Some(facts) = other.facts() {
            for r in rotations {
                if deep {
                    out.extend(facts.grant_holders_through(*r));
                } else {
                    out.extend(facts.grant_holders(*r));
                }
            }
        }
        out
    };
    let mut through: BTreeSet<[u8; 32]> = BTreeSet::new();
    if deep && let Some(facts) = other.facts() {
        for r in &sealed {
            through.extend(facts.held_through(*r).into_iter().flatten());
        }
        for r in &sealed {
            for device in facts.grant_holders(*r) {
                through.remove(&device);
            }
        }
    }
    let held_in_force = holders(&mut in_force.iter());
    let lost_by_rotation = in_force
        .iter()
        .map(|r| {
            let lost = holders(&mut core::iter::once(r))
                .into_iter()
                .filter(|d| !reached.contains(d))
                .collect();
            (*r, lost)
        })
        .collect();
    let held_out_of_force = holders(&mut sealed.iter().filter(|r| !in_force.contains(r)));
    SealedTo {
        lost_in_force: held_in_force
            .iter()
            .filter(|d| !reached.contains(*d))
            .copied()
            .collect(),
        lost_out_of_force: held_out_of_force
            .iter()
            .filter(|d| !reached.contains(*d) && !held_in_force.contains(*d))
            .copied()
            .collect(),
        lost_by_rotation,
        through,
        in_force,
        sealed,
    }
}

/// The devices `replica`'s space does not reach that a principal of
/// `other` out of force, which the space's current state is sealed to,
/// stands for, and that the principal of `rotation`, `other`'s grant
/// rotation, does not stand for: the devices that only an earlier grant key
/// still opens the state for (keys.md, 3.10 Cascades, "What a state is
/// sealed to").
fn lost_to_earlier(
    other: &crate::replica::Replica,
    sealed: &SealedTo,
    rotation: &EventId,
    reached: &BTreeSet<[u8; 32]>,
) -> BTreeSet<[u8; 32]> {
    let Some(facts) = other.facts() else {
        return BTreeSet::new();
    };
    let kept: BTreeSet<[u8; 32]> = facts.grant_holders(*rotation).into_iter().collect();
    sealed
        .sealed
        .iter()
        .filter(|r| *r != rotation && !sealed.in_force.contains(r))
        .flat_map(|r| facts.grant_holders(*r))
        .filter(|d| !reached.contains(d) && !kept.contains(d))
        .collect()
}

/// Whether a checkpoint of `other`'s chain in effect is `rotation` or in
/// its past, and neither one of `answered` nor in the past of one: the
/// response to `rotation` is the first answer to that checkpoint.
/// `answered` holds the events of `other` that the granting space's valid
/// events that rotate, and its grants of `other`, name ([`Replica::answers_in`]):
/// a key event that only delivers answers no checkpoint, though its notice
/// puts the checkpoint's principal in force (keys.md, 3.10 Cascades,
/// "Before the cascade"). An event named that the replica forgot was
/// before the checkpoint it keeps, so it answers none of the chain.
///
/// [`Replica::answers_in`]: crate::replica::Replica::answers_in
fn answers_checkpoint(
    other: &crate::replica::Replica,
    rotation: &EventId,
    answered: &[EventId],
) -> bool {
    let Some(log) = other.log() else {
        return false;
    };
    other.checkpoint_facts().chain.iter().any(|checkpoint| {
        let at = |id: &EventId| id == checkpoint || log.precedes(*checkpoint, *id);
        at(rotation) && !answered.iter().any(at)
    })
}

/// Whether a principal of `principals` is before a checkpoint of `other`'s
/// chain in effect that `rotation` is or follows: the space's state is
/// still sealed to a grant key from before that checkpoint, whatever names
/// the checkpoint since, so the response to `rotation` rotates as the first
/// answer does. `principals` are those in force, or those the space's
/// current state is sealed to, in force now or not: a grant of `other` that
/// names the checkpoint puts the principal from before it out of force, but
/// the state is still sealed to its grant key (keys.md, 3.10 Cascades,
/// "Before the cascade"). A principal the replica forgot was before the
/// checkpoint it keeps.
fn sealed_before_checkpoint(
    other: &crate::replica::Replica,
    rotation: &EventId,
    principals: &[EventId],
) -> bool {
    let Some(log) = other.log() else {
        return false;
    };
    other.checkpoint_facts().chain.iter().any(|checkpoint| {
        let at = |id: &EventId| id == checkpoint || log.precedes(*checkpoint, *id);
        at(rotation) && principals.iter().any(|p| !at(p))
    })
}

/// Whether `space` grants a space whose grant state holds several
/// rotations, which no response can notice until it is collapsed, while
/// its chain in effect holds a checkpoint that no event answering it in
/// `space` is or follows ([`answers_checkpoint`]): that checkpoint waits
/// for its answer as one whose grant state is a single rotation does
/// (keys.md, 3.10 Cascades, "Before the cascade").
fn checkpoint_awaits_collapse(state: &State, space: &EventId) -> bool {
    let Some(replica) = state.replicas.get(space) else {
        return false;
    };
    replica
        .roster()
        .members_in()
        .filter(|(member, _)| member.kind == MemberType::Space)
        .any(|(member, _)| {
            let granted = EventId(member.id);
            if !replica.counts_grant(&granted) {
                return false;
            }
            state.replicas.get(&granted).is_some_and(|other| {
                let Some(log) = other.log() else {
                    return false;
                };
                if other.grant_current().is_none_or(|g| g.ids().len() <= 1) {
                    return false;
                }
                let answered = replica.answers_in(&granted);
                other.checkpoint_facts().chain.iter().any(|checkpoint| {
                    !answered
                        .iter()
                        .any(|id| id == checkpoint || log.precedes(*checkpoint, *id))
                })
            })
        })
}

/// The spaces `space` grants whose grant state holds several rotations,
/// after changes there that cost `space` a device: no response can notice
/// such a state until it is collapsed, and until then `space` makes no
/// heal and no delivery.
fn collapses_awaited(state: &State, space: &EventId) -> Vec<EventId> {
    let Some(replica) = state.replicas.get(space) else {
        return Vec::new();
    };
    let reached: BTreeSet<[u8; 32]> = replica.devices().into_iter().map(|(d, _)| d.0).collect();
    replica
        .roster()
        .members_in()
        .filter(|(member, _)| member.kind == MemberType::Space)
        .map(|(member, _)| EventId(member.id))
        .filter(|granted| replica.counts_grant(granted))
        .filter(|granted| {
            state.replicas.get(granted).is_some_and(|other| {
                (other.grant_current().is_some_and(|g| g.ids().len() > 1)
                    || other.grant_unnoticed())
                    && !lost_through(replica, other, *granted, &reached)
                        .lost()
                        .is_empty()
            })
        })
        .collect()
}

/// The authors of the collapses among the rotations of `merged`, one per
/// collapse: its rotations that are no roster event. Each followed a state
/// of several rotations and crossed another rotation.
fn crossed(replica: &crate::replica::Replica, merged: &frasil_keys::RotationSet) -> Vec<[u8; 32]> {
    merged
        .ids()
        .iter()
        .filter(|id| !replica.is_roster(id))
        .filter_map(|id| replica.event(*id).map(|e| e.author().0))
        .collect()
}

/// The most collapses since a change that the delay of a collapse counts
/// (keys.md, 3.12 Collapsing, "Collapses that cross"). After as many, no
/// device holds back writing in a granting space for the collapse.
const COLLAPSES_COUNTED: u64 = 6;

/// The collapses since the last change, at most [`COLLAPSES_COUNTED`]: the
/// rotations that are no roster event among `merged` and its past, back to
/// the roster events, which end the walk, or to the newest of them that
/// every other rotation the walk meets, roster events included, follows or
/// precedes. That one crossed nothing: the state had settled there, and it
/// is not counted.
fn collapses_since_change(
    replica: &crate::replica::Replica,
    merged: &frasil_keys::RotationSet,
) -> u64 {
    let mut seen = BTreeSet::new();
    let mut walk: Vec<EventId> = merged.ids().to_vec();
    let mut found = Vec::new();
    let mut met = Vec::new();
    while let Some(id) = walk.pop() {
        if !seen.insert(id) {
            continue;
        }
        let Some(event) = replica.event(id) else {
            continue;
        };
        let rotates = crate::replica::visible(event).is_some_and(|v| v.rotation().is_some());
        if rotates {
            met.push(id);
        }
        if replica.is_roster(&id) {
            continue;
        }
        if rotates {
            found.push(id);
        }
        walk.extend(event.parents().iter().copied());
    }
    let Some(log) = replica.log() else {
        return (found.len() as u64).min(COLLAPSES_COUNTED);
    };
    // Newest first, so that the search stops at the newest that settled,
    // or once more than are counted lie after it.
    found.sort_by_key(|id| std::cmp::Reverse(log.height(*id)));
    for (newer, x) in found.iter().enumerate() {
        if newer as u64 >= COLLAPSES_COUNTED {
            break;
        }
        let settled = met
            .iter()
            .all(|y| x == y || log.precedes(*x, *y) || log.precedes(*y, *x));
        if settled {
            return found.iter().filter(|y| log.precedes(*x, **y)).count() as u64;
        }
    }
    (found.len() as u64).min(COLLAPSES_COUNTED)
}

/// This device's delay, in seconds, for a collapse of `merged` (keys.md,
/// 3.11 The rank and the delay, and 3.12 Collapsing, "Collapses that
/// cross"). When `merged` holds collapses, their authors come first, by
/// ascending device ID. With `k` collapses since the last change, at most
/// [`COLLAPSES_COUNTED`], the step doubles with each and every candidate
/// waits `k` steps more: so that collapses that crossed are not signed
/// beside each other again and again when key events are slow to arrive,
/// and the first author gathers more of them before it collapses again.
fn collapse_delay(
    space: &EventId,
    replica: &crate::replica::Replica,
    merged: &frasil_keys::RotationSet,
    candidates: &[[u8; 32]],
    me: &[u8; 32],
) -> Option<u64> {
    let trigger = crate::healing::trigger(merged);
    let order = rank::rank_order(&space.0, &trigger, candidates);
    let mut authors: Vec<[u8; 32]> = crossed(replica, merged)
        .into_iter()
        .filter(|author| order.contains(author))
        .collect();
    authors.sort_unstable();
    authors.dedup();
    let position = authors
        .iter()
        .chain(order.iter().filter(|c| !authors.contains(c)))
        .position(|c| c == me)? as u64;
    let k = collapses_since_change(replica, merged);
    let step = rotation_step() << k;
    Some(rank::delay(position, step).saturating_add(k * rotation_step()))
}

/// Whether an event of `granted` that a valid event of `replica`'s space
/// names, or that the record of its checkpoint in effect names, is one
/// `other`, this device's replica of `granted`, does not hold or has not
/// judged. Such an event may be a rotation of `granted`: it holds every
/// principal of `granted` out of force, and until the device judges it the
/// device signs no notice of `granted` in the space (keys.md, 3.4 Notices
/// and space principals).
pub(crate) fn names_unjudged(
    replica: &crate::replica::Replica,
    other: &crate::replica::Replica,
    granted: &EventId,
) -> bool {
    other.facts().is_some_and(|facts| {
        replica
            .named_by_valid(granted)
            .into_iter()
            .any(|named| facts.may_rotate_unjudged(named))
    })
}

/// `rotation_step`, in seconds.
pub(crate) fn rotation_step() -> u64 {
    Timer::RotationStep.spec().default.unwrap_or(5)
}

impl Engine {
    /// The responses `space` owes to changes in the spaces it grants, as
    /// this device sees them.
    pub(crate) fn owed(&self, state: &State, space: &EventId) -> Vec<Owed> {
        let Some(replica) = state.replicas.get(space) else {
            return Vec::new();
        };
        let reached: BTreeSet<[u8; 32]> = replica.devices().into_iter().map(|(d, _)| d.0).collect();
        let mut out = Vec::new();
        for (member, membership) in replica.roster().members_in() {
            if member.kind != MemberType::Space {
                continue;
            }
            let granted = EventId(member.id);
            let Some(other) = state.replicas.get(&granted) else {
                continue;
            };
            let Some(grant_state) = other.grant_current() else {
                continue;
            };
            let [rotation] = grant_state.ids() else {
                continue;
            };
            // Nor does a rotation void in the view other spaces read: its
            // notice would admit no principal at any replica, so the
            // response would be owed again at once.
            if other.grant_unnoticed() {
                continue;
            }
            let sealed = lost_through(replica, other, granted, &reached);
            // Over a grant that does not count, this space answers nothing,
            // but retires a principal of C still in force there once C's
            // grant rotation is another: it was sealed to while the grant
            // counted, or by a replica that judges the grant otherwise
            // (keys.md, 3.10 Cascades, "Grants that do not count"). So it
            // does while its state is sealed to a principal of C out of
            // force that stands for a device it does not reach and C's
            // grant rotation does not stand for, as after two grants of C
            // beside each other, the later of which names a removal in C.
            if !replica.counts_grant(&granted) {
                if sealed.in_force.iter().all(|r| r == rotation)
                    && lost_to_earlier(other, &sealed, rotation, &reached).is_empty()
                {
                    continue;
                }
                out.push(Owed {
                    granted,
                    rotation: *rotation,
                    list: false,
                    lost: sealed.lost().into_iter().collect(),
                    rotates: true,
                    breaks: false,
                    checkpoint: false,
                    retires: true,
                    below: false,
                    level: membership.level.min(Level::Write),
                });
                continue;
            }
            // A checkpoint of C in effect that no event of this space that
            // rotates has answered is owed even while its principal is in
            // force: a key event that only delivers noticed it, and sealed
            // the state this space already had to it. So is one while the
            // space's current state is sealed to a principal from before
            // it, in force or not, whatever names it.
            let checkpoint = answers_checkpoint(other, rotation, &replica.answers_in(&granted))
                || sealed_before_checkpoint(other, rotation, &sealed.sealed);
            if sealed.in_force.contains(rotation)
                && !checkpoint
                && sealed.lost_out_of_force.is_empty()
                && !sealed.lost_beside(rotation)
            {
                continue;
            }
            let lost = sealed.lost();
            // Nor a response whose notice would admit nothing: a valid
            // rotation of C that an event of this space already names is
            // neither the rotation nor in its past, so the notice would be
            // stale (keys.md, 3.4, check 4), and naming the rotation would
            // only put the principal in force out of it. Two devices fenced
            // apart by a checkpoint that waits each use a rotation of C the
            // other cannot cite; the first response stands until a rotation
            // of C follows both. While a principal in force still stands
            // for a device the space no longer reaches, the response is
            // made all the same: it rotates and leaves no principal of C
            // in force, which keeps that device out.
            let stale = other.log().is_some_and(|log| {
                replica.named_in(&granted).into_iter().any(|named| {
                    named != *rotation
                        && !log.precedes(named, *rotation)
                        && other.facts().is_some_and(|f| f.valid_rotation(named))
                })
            });
            if stale && lost.is_empty() {
                continue;
            }
            // Nor a response while an event of C that a valid event of
            // this space names is one this device does not hold or has not
            // judged: it may be a rotation of C, so it holds every
            // principal of C out of force here, the one this response
            // would notice too (keys.md, 3.4 Notices and space principals).
            // The notice would put none in force, so the response would be
            // owed again at once, and its space wrap would seal this
            // space's state to a principal that event may have put out of
            // force. The response is left to a device that judges the
            // event, and is owed here again once this device does. No
            // principal of C is in force meanwhile, and the response holds
            // back no writing here, also where the space's state is still
            // sealed to an earlier principal of C: the heal test (keys.md,
            // 3.9 Healing) fires for a device only that one stands for. An
            // event of
            // this space that is not valid names nothing: what it names
            // puts no principal out of force and holds back no response.
            if names_unjudged(replica, other, &granted) {
                continue;
            }
            // A break for every admission "from now on" in C since the
            // rotations of C that valid notices of this space admitted a
            // principal for, in force now or not, not only at the rotation
            // answered: one beside another change, or before a change,
            // reaches this response only through its past (keys.md, 3.10
            // Cascades, "The response"). After a key change of this space
            // that carried no valid notice for C, no principal of C is in
            // force, and the last valid notice still marks what was
            // answered. With none of those rotations held, as at a device
            // that forgot C's past before this space answered C's
            // checkpoint, every admission it holds counts: the response
            // admits a principal, so the next counts from there.
            let noticed = replica.noticed(&granted);
            let breaks = breaks_at(other, rotation)
                || other.log().is_some_and(|log| {
                    log.canonical().into_iter().any(|r| {
                        r != *rotation
                            && log.precedes(r, *rotation)
                            && !noticed.iter().any(|p| *p == r || log.precedes(r, *p))
                            && breaks_at(other, &r)
                    })
                });
            // A grant rotation of C that is no roster event heals, collapses
            // or cascades C's grant key: the spaces C reaches rotate.
            // So does a checkpoint of C in effect (keys.md, 3.10 Cascades,
            // and 3.17 Keys after a checkpoint): the events it left late
            // count for nothing in C, and neither do the keys they handed
            // out, so no holder count of C names a device one of them gave
            // a grant key X sealed its state to. X's new state is sealed
            // for the checkpoint's grant key, which no late event carries.
            let heals = !sealed.in_force.is_empty() && !other.is_roster(rotation) || checkpoint;
            out.push(Owed {
                granted,
                rotation: *rotation,
                list: false,
                // A restricted space has no grant state to deliver under:
                // its responses rotate (ext-restricted-spaces.md, "Keys of a
                // restricted space").
                rotates: !lost.is_empty() || breaks || heals || !Self::draws_grant(replica),
                below: sealed.below(),
                lost: lost.into_iter().collect(),
                breaks,
                checkpoint,
                retires: false,
                level: membership.level.min(Level::Write),
            });
        }
        // Revocations by the lists of persons the space grants, after the
        // list state its events last named: the space reached the device,
        // and lost it by the revocation (keys.md, 3.10 Cascades, "Which
        // spaces rotate").
        //
        // A revocation by a list that no valid event of the view names is
        // owed too. The view cannot tell that the space reached the device, so
        // the response counts no device lost and holds back no writing; it
        // rotates and names the list's heads all the same. The view
        // after a checkpoint holds no event before it (roster.md, 3.15.5
        // The world after a checkpoint), so a response made before it is
        // not among its events, and the heal test counts the checkpoint's
        // delivery for the revoked device (keys.md, 3.9 Healing). A heal
        // names nothing of the list, so its own delivery would be counted
        // for that device in turn; the response is what ends the test
        // (roster.md, 3.15.8, "Granted spaces and lists across logs").
        for (member, membership) in replica.roster().members_in() {
            if member.kind != MemberType::Person {
                continue;
            }
            let Some(list) = state.lists.get(&member.id) else {
                continue;
            };
            let log = EventId(member.id);
            // What the view's valid events name: an event that is not
            // valid names nothing, so it neither shows that the space
            // reached a device nor answers a revocation (roster.md, 3.11
            // Checks across logs, "Responses").
            let named = replica.named_by_valid(&log);
            let reached = !named.is_empty();
            let merged = list.merge();
            for id in list.canonical() {
                let Some(body) = list.body(id) else {
                    continue;
                };
                if body.action != frasil_identity::body::Action::Revoke || !merged.is_valid(id) {
                    continue;
                }
                let answered = named.iter().any(|n| *n == id || list.precedes(id, *n));
                if answered {
                    continue;
                }
                out.push(Owed {
                    granted: log,
                    rotation: id,
                    list: true,
                    lost: if reached {
                        vec![body.device.0]
                    } else {
                        Vec::new()
                    },
                    rotates: true,
                    breaks: false,
                    checkpoint: false,
                    retires: false,
                    below: false,
                    level: membership.level.min(Level::Write),
                });
            }
        }
        out
    }

    /// The grant state of `space` this device collapses, if any: one of
    /// several rotations, while the device writes and propagates there,
    /// may sign there a key event that the write rule does not refuse
    /// (roster.md, 3.10 The write rule), draws grant keys there, and could
    /// respond in a space that grants this one, whose notice names a single
    /// grant rotation;
    /// and only when the rotation it would sign has every rotation of the
    /// state in its past and follows no checkpoint that waits for votes,
    /// after which it would not count until the vote (keys.md, 3.12
    /// Collapsing, "A grant state under a grant").
    fn grant_collapse(&self, state: &State, space: &EventId) -> Option<frasil_keys::RotationSet> {
        let me = self.device_id();
        let replica = state.replicas.get(space)?;
        // Nor a collapse that every replica would refuse: its event would
        // not count, so the device is no candidate for it and holds back
        // nothing for it (keys.md, 3.12 Collapsing, "Writing meanwhile").
        if replica.level_of(&me) < Some(Level::Write)
            || replica.refuses_my_keys()
            || Self::check_may_sign(state, space).is_err()
            || !replica.propagates(&me)
            || !Self::draws_grant(replica)
        {
            return None;
        }
        // A claimant signs no key change until its successor is durable
        // (ext-invite-links.md, "Claiming", step 11).
        #[cfg(feature = "ext-invite-links")]
        if crate::invite_links::claim_unpublished(state, space) {
            return None;
        }
        let (merged, in_world) = replica.grant_to_collapse()?;
        let responds = state.replicas.iter().any(|(id, above)| {
            id != space
                && above.counts_grant(space)
                && above.level_of(&me) >= Some(Level::Write)
                && above.propagates(&me)
                && above
                    .roster()
                    .members_in()
                    .any(|(m, _)| m.kind == MemberType::Space && m.id == space.0)
        });
        if !responds {
            return None;
        }
        let log = replica.log()?;
        let (_, prev) = Self::next(state, space, &me);
        let parents = replica.parents(prev);
        let follows = merged.ids().iter().all(|rotation| {
            parents
                .iter()
                .any(|parent| parent == rotation || log.precedes(*rotation, *parent))
        });
        let after_waiting = replica.checkpoint_facts().pending.iter().any(|waiting| {
            parents.iter().any(|parent| {
                *parent == waiting.checkpoint || log.precedes(waiting.checkpoint, *parent)
            })
        });
        // The world of a checkpoint that waits for votes, with none in
        // effect: the view counts what follows the checkpoint (roster.md,
        // 3.15.5, "Verdicts"), so the collapse counts at once.
        (follows && (in_world || !after_waiting)).then(|| merged.clone())
    }

    /// Whether a change that cost `space` a device, or a checkpoint in
    /// effect of a space it grants, waits for its cascaded rotation: until
    /// then this device writes nothing to the space. A checkpoint waits
    /// also while the granted space's grant state holds several rotations
    /// and owes no response yet.
    ///
    /// A granted space whose grant state holds several rotations owes no
    /// response until it is collapsed, since no notice can name it. While
    /// the changes that made it cost the space a device, a device that can
    /// make the collapse itself now waits, until the space has answered;
    /// any other device writes on, as it did before the changes. So does
    /// every device once [`COLLAPSES_COUNTED`] collapses have crossed: a
    /// writer of the granted space that keeps signing rotations beside the
    /// others' would otherwise keep every one of them from writing (keys.md,
    /// 3.12 Collapsing, "Writing meanwhile").
    ///
    /// A granted space that still owes a rotation itself, for devices the
    /// principal of its current grant rotation in force here stands for,
    /// holds back only a device that could make that rotation below: it
    /// does so after its own delay at the latest, and any other device
    /// writes on (keys.md, 3.10 Cascades, "Before the cascade"). So does a
    /// response owed only for devices that left a space further down the
    /// chain: it holds back a candidate for it alone.
    pub(crate) fn cascade_waits(&self, state: &State, space: &EventId) -> bool {
        self.owed(state, space).iter().any(|o| {
            o.holds_writing() && (!o.binds_candidates_only() || self.can_respond(state, space, o))
        }) || self
            .awaited_below(state, space, &mut vec![*space])
            .keys()
            .any(|granted| self.can_answer(state, granted, &mut vec![*space]))
            || checkpoint_awaits_collapse(state, space)
            || collapses_awaited(state, space).iter().any(|granted| {
                // A grant state of one rotation that no notice can name
                // holds every device, as the response it stands in for
                // would: until the key change that follows it is answered,
                // the space's state is still open to the device it lost.
                state
                    .replicas
                    .get(granted)
                    .is_some_and(crate::replica::Replica::grant_unnoticed)
                    || self.grant_collapse(state, granted).is_some_and(|merged| {
                        state.replicas.get(granted).is_some_and(|other| {
                            collapses_since_change(other, &merged) < COLLAPSES_COUNTED
                        })
                    })
            })
    }

    /// The spaces `space` grants over a grant that counts that have not
    /// answered a change yet, each with the devices `space` waits on there:
    /// the principal of the granted space's current grant rotation is in
    /// force in `space` and stands for devices `space` no longer reaches,
    /// and the granted space has yet to exclude them, since it owes a
    /// response, awaits a collapse or waits in turn on a space it grants
    /// ([`Self::pending_below`]). Until the granted space rotates, `space`
    /// has not been answered: no response is owed in `space`, which can
    /// notice nothing newer, and a device that finds the wait makes no heal
    /// there and no delivery but to a person's new device (keys.md, 3.10
    /// Cascades, "Before the cascade").
    ///
    /// `path` holds the spaces on the way here, `space` last, so that a
    /// cycle of grants is followed once, and no further than a chain of
    /// counted grants reaches (roster.md, 3.3).
    fn awaited_below(
        &self,
        state: &State,
        space: &EventId,
        path: &mut Vec<EventId>,
    ) -> BTreeMap<EventId, BTreeSet<[u8; 32]>> {
        let mut out = BTreeMap::new();
        let Some(replica) = state.replicas.get(space) else {
            return out;
        };
        if path.len() >= frasil_space::graph::MAX_GRANT_DEPTH {
            return out;
        }
        let mut reached: Option<BTreeSet<[u8; 32]>> = None;
        for (member, _) in replica.roster().members_in() {
            if member.kind != MemberType::Space {
                continue;
            }
            let granted = EventId(member.id);
            if path.contains(&granted) || !replica.counts_grant(&granted) {
                continue;
            }
            let Some(other) = state.replicas.get(&granted) else {
                continue;
            };
            let Some([rotation]) = other.grant_current().map(frasil_keys::RotationSet::ids) else {
                continue;
            };
            let reached = reached
                .get_or_insert_with(|| replica.devices().into_iter().map(|(d, _)| d.0).collect());
            // The devices of that rotation's principal, when it is in force
            // here, that this space no longer reaches.
            let sealed = lost_through(replica, other, granted, reached);
            let Some(lost) = sealed
                .lost_by_rotation
                .get(rotation)
                .filter(|lost| !lost.is_empty())
            else {
                continue;
            };
            path.push(granted);
            let pending = self.pending_below(state, &granted, path);
            path.pop();
            let awaited: BTreeSet<[u8; 32]> = pending.intersection(lost).copied().collect();
            if !awaited.is_empty() {
                out.insert(granted, awaited);
            }
        }
        out
    }

    /// The devices `space` has yet to exclude by a rotation: those the
    /// responses it owes lost it, those the collapses it awaits in a space
    /// it grants stand for, and those it waits on in a space it grants in
    /// turn ([`Self::awaited_below`]). `path` ends with `space`.
    fn pending_below(
        &self,
        state: &State,
        space: &EventId,
        path: &mut Vec<EventId>,
    ) -> BTreeSet<[u8; 32]> {
        let mut pending: BTreeSet<[u8; 32]> = self
            .owed(state, space)
            .into_iter()
            .flat_map(|o| o.lost)
            .collect();
        if let Some(replica) = state.replicas.get(space) {
            let awaited = collapses_awaited(state, space);
            if !awaited.is_empty() {
                let reached: BTreeSet<[u8; 32]> =
                    replica.devices().into_iter().map(|(d, _)| d.0).collect();
                for granted in awaited {
                    if let Some(other) = state.replicas.get(&granted) {
                        pending.extend(lost_through(replica, other, granted, &reached).lost());
                    }
                }
            }
        }
        pending.extend(
            self.awaited_below(state, space, path)
                .into_values()
                .flatten(),
        );
        pending
    }

    /// Whether this device is a candidate for the response `owed` in
    /// `space`, as [`Engine::maintain`] weighs one: it writes and
    /// propagates there and may sign there, and for a change in a granted
    /// space it can notice that space's grant rotation (keys.md, 3.10
    /// Cascades, "Who rotates").
    fn can_respond(&self, state: &State, space: &EventId, owed: &Owed) -> bool {
        let me = self.device_id();
        let Some(replica) = state.replicas.get(space) else {
            return false;
        };
        replica.level_of(&me) >= Some(Level::Write)
            && !replica.refuses_my_keys()
            && Self::check_may_sign(state, space).is_ok()
            && replica.propagates(&me)
            && (owed.list || owed.retires || self.notice_of(state, &owed.granted).is_ok())
    }

    /// Whether this device can make a rotation of `space` that a space
    /// granting it waits on ([`Self::awaited_below`]): a response that
    /// holds writing there and that it is a candidate for, a collapse of a
    /// grant state `space` awaits that it can make and that still holds
    /// writing back, fewer than [`COLLAPSES_COUNTED`] collapses having
    /// crossed (keys.md, 3.12 Collapsing, "Writing meanwhile"), or the
    /// same in a space `space` waits on in turn. `path` holds the spaces
    /// on the way here, without `space`.
    fn can_answer(&self, state: &State, space: &EventId, path: &mut Vec<EventId>) -> bool {
        if path.len() >= frasil_space::graph::MAX_GRANT_DEPTH {
            return false;
        }
        if self
            .owed(state, space)
            .iter()
            .any(|o| o.holds_writing() && self.can_respond(state, space, o))
        {
            return true;
        }
        if collapses_awaited(state, space).iter().any(|granted| {
            self.grant_collapse(state, granted).is_some_and(|merged| {
                state
                    .replicas
                    .get(granted)
                    .is_some_and(|other| collapses_since_change(other, &merged) < COLLAPSES_COUNTED)
            })
        }) {
            return true;
        }
        path.push(*space);
        let below = self
            .awaited_below(state, space, path)
            .into_keys()
            .any(|granted| self.can_answer(state, &granted, path));
        path.pop();
        below
    }

    /// The spaces granted by `space` that owe a response, as this device
    /// sees them, each with the grant rotation the response would notice.
    pub async fn owed_responses(&self, space: &EventId) -> Vec<(EventId, EventId)> {
        let state = self.lock().await;
        self.owed(&state, space)
            .into_iter()
            .map(|o| (o.granted, o.rotation))
            .collect()
    }

    /// Runs the space's heals and cascades (module docs): signs what is due
    /// at this device now, after its rank delay, and nothing else.
    ///
    /// It also delivers, once no response is owed, the states a grant
    /// "with history" by this device owed its newcomers and the key events
    /// after the grant did not deliver, while the device runs.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownSpace`]; [`Error::SyncBeforeWriting`]; the store's;
    /// a failed delivery of those states, which it tries again next time;
    /// as [`Engine::resign_beside_waiting`], which signs this device's own
    /// removals beside a waiting checkpoint again before anything else.
    pub async fn maintain(&self, space: EventId) -> Result<Maintained> {
        let mut state = self.lock().await;
        let me = self.device_id();
        let now = self.read_timeline(&mut state).await?;
        let replica = state.replicas.get(&space).ok_or(Error::UnknownSpace)?;
        // Nor a key event that every replica would refuse, again at each pass.
        if replica.level_of(&me) < Some(Level::Write)
            || replica.refuses_my_keys()
            || Self::check_may_sign(&state, &space).is_err()
        {
            return Ok(Maintained::default());
        }
        // Whatever this pass signs may be the device's vote for a waiting
        // checkpoint: its own removals beside it go first, before the heals
        // are weighed, since they change the state to heal (roster.md,
        // 3.15.7, "Work concurrent with a checkpoint").
        Box::pin(self.resign_beside_locked(&mut state, space)).await?;
        let replica = state.replicas.get(&space).ok_or(Error::UnknownSpace)?;
        let propagates = replica.propagates(&me);
        // Responses this device may make: it propagates in both spaces and
        // can notice the granted space's rotation.
        let owed: Vec<Owed> = self
            .owed(&state, &space)
            .into_iter()
            .filter(|o| {
                propagates && (o.list || o.retires || self.notice_of(&state, &o.granted).is_ok())
            })
            .collect();
        // A device whose only path into the space is through a granted
        // space, and that holds sealed a key change it cannot open beside
        // the state it holds, answers after every candidate whose path
        // passes through no granted space: those hold that key change's key
        // and answer with a delivery, where its own response would rotate
        // beside it (keys.md, 3.10 Cascades, "Who rotates").
        let responds = owed.iter().any(|o| !o.list);
        let direct: BTreeSet<[u8; 32]> = if responds {
            Self::direct_recipients(replica, &[], &state.lists, &state.replicas)
                .into_keys()
                .map(|d| d.0)
                .collect()
        } else {
            BTreeSet::new()
        };
        let after_direct = responds && !direct.contains(&me.0) && replica.holds_unopened_rotation();
        let mut due = Vec::new();
        let mut sights = Vec::new();
        for o in &owed {
            // The candidates: the space's writer devices that propagate,
            // and for a change in a granted space, propagate there too.
            let other = state.replicas.get(&o.granted);
            let candidates: Vec<[u8; 32]> = replica
                .devices()
                .into_iter()
                .filter(|(d, level)| {
                    *level >= Level::Write
                        && replica.propagates(d)
                        && (o.list || other.is_some_and(|c| c.propagates(d)))
                })
                .map(|(d, _)| d.0)
                .collect();
            let Some(mut position) = rank::position(&space.0, &o.rotation.0, &candidates, &me.0)
            else {
                continue;
            };
            if after_direct && !o.list {
                position += candidates.iter().filter(|d| direct.contains(*d)).count() as u64;
            }
            // The trigger's first sight: its event record's, in the granted
            // space's log or the person's list. A revocation by a list the
            // view does not name is first seen when the view first calls
            // for its response, under the checkpoint in effect: the
            // revocation's own record may be far older than that view, and
            // every candidate's delay from it long past (keys.md, 3.11 The
            // rank and the delay).
            let unnamed = o.list && o.lost.is_empty();
            let key = if unnamed {
                let mut trigger = o.rotation.0.to_vec();
                if let Some(root) = replica.checkpoint_facts().chain.last() {
                    trigger.extend_from_slice(&root.0);
                }
                (space, trigger)
            } else {
                (space, o.rotation.0.to_vec())
            };
            let first = if unnamed {
                state.heal_sights.get(&key).copied().unwrap_or(now)
            } else {
                other
                    .and_then(|c| c.first_sight(&o.rotation).copied())
                    .or_else(|| state.list_sights.get(&o.rotation).copied())
                    .or_else(|| state.heal_sights.get(&key).copied())
                    .unwrap_or(now)
            };
            sights.push((key, first));
            if rank::due(&first, &now, position, rotation_step()) {
                due.push(o.clone());
            }
        }
        for (key, first) in sights {
            state.heal_sights.entry(key).or_insert(first);
        }
        if due.iter().any(|o| o.rotates) {
            let breaks = due.iter().any(|o| o.breaks);
            let id = Box::pin(self.rotate(&mut state, space, &owed, breaks)).await?;
            drop(state);
            Box::pin(self.after_rotation(space, &owed)).await?;
            return Ok(Maintained {
                rotation: Some(id),
                delivery: None,
            });
        }
        // A collapse of the space's own grant state that this device can
        // make comes first, and answers these too: a response that only
        // delivers may be owed again at every pass, and would keep the
        // collapse from coming.
        if !due.is_empty() && self.grant_collapse(&state, &space).is_none() {
            let id = Box::pin(self.deliver_responses(&mut state, space, &due)).await?;
            return Ok(Maintained {
                rotation: None,
                delivery: Some(id),
            });
        }
        // While a change that cost the space a device waits for its
        // response, or for the collapse of a space it grants, this device
        // makes nothing else in the space: no delivery to a person's new
        // device, which the cascaded rotation reaches anyway, and no heal,
        // which is left to the cascade's candidates, ranked by the change.
        // Only its own collapse goes on, below: a space it grants may wait
        // for that collapse in turn. While a collapse in a granted space is
        // awaited, which may take as long as every candidate is away, a
        // person's new device is still delivered to, by a device that may
        // write to the space meanwhile (keys.md, 3.12 Collapsing, "A grant
        // state under a grant"). So it is while the space waits on a space
        // it grants, which has yet to exclude devices the space's principal
        // of it stands for, and which may take as long as every device that
        // can make the rotation below is away: no heal, which the response
        // would repeat, and a person's new device is delivered to by a
        // device that may write to the space meanwhile (keys.md, 3.10
        // Cascades, "Before the cascade").
        let owing = !owed.is_empty() || self.owed(&state, &space).iter().any(Owed::holds_writing);
        let held = owing
            || !collapses_awaited(&state, &space).is_empty()
            || !self
                .awaited_below(&state, &space, &mut vec![space])
                .is_empty();
        // A person's new devices, which this device's copy of the list holds
        // and the space's list copies do not (identity.md, "Other spaces";
        // admission.md, "A person's new device"): after the rank delay from
        // the add's first sight, the current state goes to the devices, the
        // list to the space, and a welcome to each device.
        let replica = state.replicas.get(&space).ok_or(Error::UnknownSpace)?;
        let found = if owing || held && self.cascade_waits(&state, &space) {
            Vec::new()
        } else {
            list_additions(&state, &space, &me)
        };
        // The candidates: the space's writer devices that propagate, other
        // than the new devices, which hold nothing to deliver.
        let new: BTreeSet<DeviceId> = found
            .iter()
            .flat_map(|added| added.recipients.iter().map(|r| r.keys.device_id()))
            .collect();
        let candidates: Vec<[u8; 32]> = replica
            .devices()
            .into_iter()
            .filter(|(d, level)| {
                *level >= Level::Write && replica.propagates(d) && !new.contains(d)
            })
            .map(|(d, _)| d.0)
            .collect();
        let mut additions = Vec::new();
        for added in found {
            let due = added.adds.iter().any(|add| {
                rank::position(&space.0, &add.0, &candidates, &me.0).is_some_and(|position| {
                    let first = state.list_sights.get(add).copied().unwrap_or(now);
                    rank::due(&first, &now, position, rotation_step())
                })
            });
            if due {
                additions.push(added);
            }
        }
        if !additions.is_empty() {
            drop(state);
            let mut delivered = None;
            for added in additions {
                let new: BTreeSet<DeviceId> = added
                    .recipients
                    .iter()
                    .map(|r| r.keys.device_id())
                    .collect();
                // The delivery first: the list's copy in the space is what
                // marks the devices reached, so it goes in only once they
                // are. A delivery that fails, or that finds none of the new
                // devices inside when it is signed, leaves the add
                // unpublished, and the next maintenance tries again; the
                // other persons' adds and the rest of upkeep go on. It
                // wraps the current state for every inside device as the
                // space stands at signing, as upkeep's do, so that every
                // replica reads whom it reached (identity.md, "Other
                // spaces"; `crate::healing`).
                let Some((delivery, mut wraps)) =
                    Box::pin(self.deliver_if(space, added.recipients, true)).await?
                else {
                    continue;
                };
                // Welcomes go to the new devices alone.
                wraps.retain(|device, _| new.contains(device));
                // The welcomes at rest before the list's copy: a crash
                // between the delivery and them leaves the add unpublished,
                // so the next maintenance delivers and welcomes again.
                #[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
                Box::pin(self.welcome_person(space, added.person, added.level, delivery, &wraps))
                    .await?;
                #[cfg(not(any(feature = "server", feature = "iroh", feature = "server-socket")))]
                let _ = (wraps, added.level);
                Box::pin(self.publish_list(space, &added.person)).await?;
                delivered = Some(delivery);
            }
            if delivered.is_some() {
                return Ok(Maintained {
                    rotation: None,
                    delivery: delivered,
                });
            }
            state = self.lock().await;
        }
        // Heals, after the rank delay from the first sight of the test.
        let replica = state.replicas.get(&space).ok_or(Error::UnknownSpace)?;
        let mut heal_due = false;
        let mut sights = Vec::new();
        for heal in replica.heals().iter().filter(|_| !held) {
            let trigger = crate::healing::trigger(&heal.state);
            // A heal's trigger is a state, which has no event record: its
            // first sight is kept while the device runs, and after a
            // restart is taken as the newest first sight among the view's
            // events, which is never earlier than the test first fired.
            let first = state
                .heal_sights
                .get(&(space, trigger.clone()))
                .copied()
                .or_else(|| replica.latest_sight().copied())
                .unwrap_or(now);
            sights.push(((space, trigger.clone()), first));
            let Some(position) = rank::position(&space.0, &trigger, &heal.candidates, &me.0) else {
                continue;
            };
            heal_due |= rank::due(&first, &now, position, rotation_step());
        }
        // A grant state of several rotations, which no space granting this
        // one can notice: collapsed by a writer that propagates and could
        // respond there, after the rank delay over the writers that
        // propagate, with the state as the trigger (keys.md, 3.12
        // Collapsing, "A grant state under a grant"). A heal due at the
        // same time is a grant rotation too and collapses it.
        if !heal_due && let Some(merged) = self.grant_collapse(&state, &space) {
            let trigger = crate::healing::trigger(&merged);
            let first = state
                .heal_sights
                .get(&(space, trigger.clone()))
                .copied()
                .or_else(|| replica.latest_sight().copied())
                .unwrap_or(now);
            sights.push(((space, trigger.clone()), first));
            let candidates: Vec<[u8; 32]> = replica
                .devices()
                .into_iter()
                .filter(|(d, level)| *level >= Level::Write && replica.propagates(d))
                .map(|(d, _)| d.0)
                .collect();
            heal_due = collapse_delay(&space, replica, &merged, &candidates, &me.0)
                .is_some_and(|delay| lower(&first, &now) >= delay);
        }
        for (key, first) in sights {
            state.heal_sights.entry(key).or_insert(first);
        }
        // A claimant heals only once its successor is durable: until then
        // its connections present the state the invite key held, under
        // whose upload key the successor goes to peers
        // (ext-invite-links.md, "Claiming", step 11, and "Keys", the heal).
        #[cfg(feature = "ext-invite-links")]
        if heal_due && crate::invite_links::claim_unpublished(&state, &space) {
            heal_due = false;
        }
        if heal_due {
            // A collapse made while responses are owed answers those this
            // device can make, and breaks where one of them does.
            let breaks = owed.iter().any(|o| o.breaks);
            let id = Box::pin(self.rotate(&mut state, space, &owed, breaks)).await?;
            drop(state);
            Box::pin(self.after_rotation(space, &owed)).await?;
            return Ok(Maintained {
                rotation: Some(id),
                delivery: None,
            });
        }
        if held {
            return Ok(Maintained::default());
        }
        // The current state, to inside devices that derive none, then every
        // other state inside devices are entitled to and derive none
        // (keys.md, "Deliveries", items 1 and 2): each after the rank delay
        // over the writer devices less those that lack it, with its
        // `encode_set` as the trigger, from the first sight of the lack, by
        // a device that holds it. The key event wraps the state for every
        // inside device of every member entitled to it, those that hold it
        // included: a wrap names no recipient, so only a delivery made for
        // all of them tells every replica whom it reached, which ends the
        // lack at each (`crate::healing`). This device delivers a state
        // once to the same lacking devices while it runs.
        //
        // A lack is the state and the devices that lack it: its first
        // sight is kept while each of those devices still lacks it, more
        // joining them included, and is forgotten once one no longer does,
        // so that a later lack of the same state ranks the writers again
        // (keys.md, "The rank and the delay"). After a restart, the first
        // sight is the first time this device finds the lack, so writers
        // that start together still deliver one after another.
        let replica = state.replicas.get(&space).ok_or(Error::UnknownSpace)?;
        let lacks: Vec<(crate::healing::Lacking, bool)> = replica
            .lacking()
            .map(|l| (l.clone(), true))
            .into_iter()
            .chain(
                replica
                    .entitled_lacking()
                    .iter()
                    .map(|l| (l.clone(), false)),
            )
            .filter(|(l, _)| replica.state_key(&l.state).is_some())
            .collect();
        let keys: BTreeSet<Vec<u8>> = lacks.iter().map(|(l, _)| lack_key(l)).collect();
        let triggers: BTreeSet<Vec<u8>> = lacks
            .iter()
            .map(|(l, _)| crate::healing::trigger(&l.state))
            .collect();
        let held = &mut *state;
        let sights = held.lack_sights.entry(space).or_default();
        sights.retain(|trigger, _| triggers.contains(trigger));
        held.delivered_states
            .retain(|(of, key)| *of != space || keys.contains(key));
        let mut due = Vec::new();
        for (lacking, current) in lacks {
            let trigger = crate::healing::trigger(&lacking.state);
            let key = lack_key(&lacking);
            let first = match sights.get_mut(&trigger) {
                // A lack that only grows is the same lack.
                Some((devices, first))
                    if devices
                        .iter()
                        .all(|d| lacking.devices.binary_search(d).is_ok()) =>
                {
                    devices.clone_from(&lacking.devices);
                    *first
                }
                _ => {
                    sights.insert(trigger.clone(), (lacking.devices.clone(), now));
                    now
                }
            };
            let ranked = rank::position(&space.0, &trigger, &lacking.candidates, &me.0)
                .is_some_and(|position| rank::due(&first, &now, position, rotation_step()));
            if ranked && !held.delivered_states.contains(&(space, key.clone())) {
                due.push((key, lacking, current));
            }
        }
        // The first lack due, alone when it is the current state;
        // otherwise with every other state due that goes to the same
        // recipients, as many as one key event carries (keys.md,
        // "Deliveries", item 2).
        let replica = state.replicas.get(&space).ok_or(Error::UnknownSpace)?;
        let all = self.recipients_after(replica, &[], &state.lists, &state.replicas);
        let mut chosen: Option<Planned> = None;
        for (key, lacking, current) in due {
            let mut to = delivery_recipients(&lacking, all.clone());
            if !current {
                earlier_state_seeds(replica, &mut to);
            }
            let principals = principal_recipients(replica, &lacking);
            if to.is_empty() && principals.is_empty() {
                continue;
            }
            match &mut chosen {
                None => chosen = Some((current, vec![(key, lacking.state)], to, principals)),
                Some((false, states, planned, through))
                    if !current
                        && states.len()
                            < writer::states_per_event(0, planned.len() + through.len())
                        && same_recipients(planned, &to)
                        && same_principals(through, &principals) =>
                {
                    states.push((key, lacking.state));
                }
                Some(_) => {}
            }
        }
        let Some((current, states, to, principals)) = chosen else {
            return Ok(Maintained::default());
        };
        let (keys, delivered): (Vec<Vec<u8>>, Vec<frasil_keys::RotationSet>) =
            states.into_iter().unzip();
        // Signed under the lock the plan was made in: a member removed or
        // lowered meanwhile is not among the recipients, and the state is
        // the one found lacking (keys.md, "Deliveries").
        let made = if current {
            Box::pin(self.deliver_current_in(
                &mut state,
                space,
                to,
                None,
                false,
                delivered.first(),
                false,
                principals,
            ))
            .await?
            .map(|(id, _)| id)
        } else {
            Box::pin(self.deliver_states_in(&mut state, space, delivered, to, principals))
                .await?
                .first()
                .copied()
        };
        // Marked once signed: a delivery that failed is tried again.
        state
            .delivered_states
            .extend(keys.into_iter().map(|key| (space, key)));
        Ok(Maintained {
            rotation: None,
            delivery: made,
        })
    }

    /// Delivers at once, with no rank delay, every content state other than
    /// the current one that the view shows `newcomers` to be entitled to
    /// and to lack, where this device holds it, other than provisionally
    /// (keys.md, "Deliveries": the granter completes items 2 and 5 for the
    /// devices its grant admits "with history"). Each key event wraps its
    /// states for every inside device of every member entitled to them, as
    /// upkeep's deliveries do, so every replica reads whom it reached;
    /// states owed to the same devices share key events. Returns them.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownSpace`]; as [`Engine::deliver_states`].
    pub(crate) async fn deliver_owed(
        &self,
        space: EventId,
        newcomers: &BTreeSet<DeviceId>,
    ) -> Result<Vec<EventId>> {
        // Planned and signed under one lock, so that the recipients are
        // those of the space as it stands at signing (keys.md,
        // "Deliveries").
        let mut state = self.lock().await;
        let mut groups: Vec<(Vec<frasil_keys::RotationSet>, Vec<writer::Recipient>)> = Vec::new();
        let mut delivered = Vec::new();
        {
            let replica = state.replicas.get(&space).ok_or(Error::UnknownSpace)?;
            let all = self.recipients_after(replica, &[], &state.lists, &state.replicas);
            for lacking in replica.entitled_lacking() {
                let owed = lacking
                    .devices
                    .iter()
                    .any(|d| newcomers.contains(&DeviceId(*d)));
                let held = replica
                    .state_key(&lacking.state)
                    .is_some_and(|(_, provisional)| !provisional);
                if !owed || !held {
                    continue;
                }
                let mut to = delivery_recipients(lacking, all.clone());
                earlier_state_seeds(replica, &mut to);
                if to.is_empty() {
                    continue;
                }
                delivered.push((space, lack_key(lacking)));
                match groups
                    .iter_mut()
                    .find(|(_, group)| same_recipients(group, &to))
                {
                    Some((states, _)) => states.push(lacking.state.clone()),
                    None => groups.push((vec![lacking.state.clone()], to)),
                }
            }
        }
        let mut out = Vec::new();
        for (states, to) in groups {
            out.extend(
                Box::pin(self.deliver_states_in(&mut state, space, states, to, Vec::new())).await?,
            );
        }
        // Marked once signed: what a failed signing left stays owed, and
        // this device's upkeep delivers it too.
        state.delivered_states.extend(delivered);
        Ok(out)
    }

    /// Hands members admitted "from now on" the body keys they are owed
    /// (admission.md, "Top-ups"): for each space event or unit of a break's top-up
    /// set that this device opened and whose body key no body-keys unit
    /// after the break carries, after this device's rank delay over the
    /// space's writer devices, with the event's ID as the trigger, from its
    /// first sight of the event. The keys due go out in `frasil:body-keys`
    /// units of the system stream, sealed under the current state. Returns
    /// the units written.
    ///
    /// Every member is owed, the same way, the body key of each space event
    /// sealed under a state that no delivery reaches, whose rotation is
    /// void or late under the chain in effect (roster.md, 3.9, "Body keys
    /// of states no delivery reaches"): where this device opened the event
    /// itself and holds a final verdict for it, with the rank delay counted
    /// from when this device first found it owed, so that the first device
    /// in rank order writes it and the others find it carried.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownSpace`]; as [`Engine::publish_body_keys`].
    pub async fn top_up(&self, space: EventId) -> Result<Vec<EventId>> {
        let due: Vec<EventId> = {
            let mut state = self.lock().await;
            let me = self.device_id();
            let now = self.read_timeline(&mut state).await?;
            let replica = state.replicas.get(&space).ok_or(Error::UnknownSpace)?;
            // The uncounted events this device can hand: opened under keys
            // it holds, never under a body key handed to it.
            let uncounted: Vec<EventId> = replica
                .uncounted()
                .iter()
                .copied()
                .filter(|id| replica.opened_itself(id) && !replica.top_ups().contains(id))
                .collect();
            if (replica.top_ups().is_empty() && uncounted.is_empty())
                || replica.level_of(&me) < Some(Level::Write)
                || Self::check_may_sign(&state, &space).is_err()
            {
                return Ok(Vec::new());
            }
            let candidates: Vec<[u8; 32]> = replica
                .devices()
                .into_iter()
                .filter(|(_, level)| *level >= Level::Write)
                .map(|(d, _)| d.0)
                .collect();
            // An event with no recorded first sight, such as one this
            // device wrote, is first seen when the device first finds it
            // owed: kept while it runs, as a heal's trigger is, and after a
            // restart taken as the newest first sight among the view's
            // events.
            let latest = replica.latest_sight().copied();
            let owed: Vec<(EventId, Option<Reading>)> = replica
                .top_ups()
                .iter()
                .copied()
                .filter(|id| replica.body_key(id).is_some())
                .map(|id| (id, replica.first_sight(&id).copied()))
                .collect();
            let mut due = Vec::new();
            for (id, recorded) in owed {
                let first = match recorded {
                    Some(first) => first,
                    None => *state
                        .heal_sights
                        .entry((space, id.0.to_vec()))
                        .or_insert(latest.unwrap_or(now)),
                };
                if rank::position(&space.0, &id.0, &candidates, &me.0)
                    .is_some_and(|position| rank::due(&first, &now, position, rotation_step()))
                {
                    due.push(id);
                }
            }
            // An uncounted event became owed when a checkpoint left its
            // rotation late or the view found it void, long after its
            // first sight: its delay counts from when this device first
            // found it owed, kept while the device runs.
            state
                .uncounted_sights
                .retain(|(of, id), _| *of != space || uncounted.contains(id));
            for id in uncounted {
                let first = *state.uncounted_sights.entry((space, id)).or_insert(now);
                if rank::position(&space.0, &id.0, &candidates, &me.0)
                    .is_some_and(|position| rank::due(&first, &now, position, rotation_step()))
                {
                    due.push(id);
                }
            }
            due
        };
        let mut written = Vec::new();
        for chunk in due.chunks(frasil_units::limits::MAX_BODY_KEYS) {
            written.push(self.publish_body_keys(space, chunk).await?);
        }
        Ok(written)
    }

    /// After a rotation that answers a list's revocation, the list's new
    /// state goes to the space as a `frasil:list` unit, which waited for the
    /// rotation (keys.md, "Cascades", "Before the cascade").
    pub(crate) async fn after_rotation(&self, space: EventId, owed: &[Owed]) -> Result<()> {
        let persons: BTreeSet<[u8; 32]> = owed
            .iter()
            .filter(|o| o.list)
            .map(|o| o.granted.0)
            .collect();
        for person in persons {
            self.publish_list(space, &person).await?;
        }
        Ok(())
    }

    /// [`Engine::maintain`] for every space the device holds, each once;
    /// what each signed. With `ext-invite-links`, each space's invites are
    /// maintained first. A space whose upkeep fails is left there, and the
    /// spaces after it are kept up all the same.
    ///
    /// # Errors
    ///
    /// The store's; the first failure of a space's upkeep, once every
    /// space had its turn.
    pub async fn maintain_all(&self) -> Result<Vec<(EventId, Maintained)>> {
        let mut out = Vec::new();
        self.forget_stale_claims().await?;
        // A space kept in memory only goes at `SessionEnded`, and once this
        // device learns of its removal (ext-guests.md, "Nothing at rest").
        #[cfg(feature = "ext-guests")]
        self.forget_ended_memory_only().await?;
        // The person's device list: late revocations re-signed, its
        // pending checkpoint voted for, a checkpoint proposed when due
        // (identity.md, 3.16 List checkpoints).
        match Box::pin(self.maintain_list_checkpoint()).await {
            Ok(_) | Err(Error::NotAllowed(_) | Error::Class(_)) => {}
            Err(error) => return Err(error),
        }
        // Every list's events before its list checkpoint in effect, when the
        // policy forgets (identity.md, "List checkpoints", "Forgetting").
        if self.checkpoint_policy().forget {
            self.forget_lists_before_checkpoints().await?;
        }
        // The items of this device's leave requests that are past their 30
        // days, or that the roster settled (admission.md, 3.17 Leave
        // requests, "When the items end").
        self.settle_leaves().await?;
        // The declines whose 30 days passed are unconfirmed, and those
        // settled 30 days ago go (admission.md, 3.10 Welcomes, "A declined
        // welcome").
        self.settle_declines().await?;
        // The decline notices the personal space carries that this device
        // has yet to take, and those kept to read again (admission.md, 3.10
        // Welcomes, "The person's other devices").
        self.take_notices_again().await?;
        // One space's failure ends upkeep for that space only: the
        // spaces after it are kept up all the same, and the first
        // failure is returned once every space had its turn.
        let mut failed = None;
        for space in self.presentable_spaces().await {
            if let Err(error) = Box::pin(self.maintain_space(space, &mut out)).await {
                failed.get_or_insert(error);
            }
        }
        match failed {
            Some(error) => Err(error),
            None => Ok(out),
        }
    }

    /// The upkeep of one space in [`Engine::maintain_all`], pushing what
    /// [`Engine::maintain`] signed there to `out`.
    async fn maintain_space(
        &self,
        space: EventId,
        out: &mut Vec<(EventId, Maintained)>,
    ) -> Result<()> {
        let done = Box::pin(self.maintain_space_writes(space, out)).await;
        // Heartbeats under a bounded window (ext-guests.md), last, and
        // whatever the rest did: only another member's answer to one opens
        // an elapsed window again, which the rest may have waited for
        // (roster.md, 3.15.7, "Work concurrent with a checkpoint").
        #[cfg(feature = "ext-guests")]
        match self.heartbeat(space).await {
            Ok(_) | Err(Error::UnknownSpace | Error::NotAllowed(_) | Error::Class(_)) => {}
            Err(error) => return done.and(Err(error)),
        }
        done
    }

    /// [`Engine::maintain_space`] but the heartbeat.
    async fn maintain_space_writes(
        &self,
        space: EventId,
        out: &mut Vec<(EventId, Maintained)>,
    ) -> Result<()> {
        // Invites' closes and revocations (ext-invite-links.md,
        // "Administering devices").
        #[cfg(feature = "ext-invite-links")]
        match self.maintain_invites(space).await {
            Ok(_) | Err(Error::UnknownSpace | Error::NotAllowed(_)) => {}
            Err(error) => return Err(error),
        }
        // An agent's adds relayed, and the members newly vouched for
        // delivered to (ext-recovery-agent.md).
        #[cfg(feature = "ext-recovery-agent")]
        match self.relay_agent_adds(space).await {
            Ok(()) | Err(Error::UnknownSpace | Error::NotAllowed(_) | Error::Class(_)) => {}
            Err(error) => return Err(error),
        }
        match Box::pin(self.maintain(space)).await {
            Ok(done) if done != Maintained::default() => out.push((space, done)),
            Ok(_) | Err(Error::UnknownSpace | Error::NotAllowed(_) | Error::Class(_)) => {}
            Err(error) => return Err(error),
        }
        // Checkpoints: votes, late work, proposals and forgetting
        // (roster.md, 3.15.7 Clients).
        match Box::pin(self.maintain_checkpoints(space)).await {
            Ok(_)
            | Err(
                Error::UnknownSpace
                | Error::NotAllowed(_)
                | Error::SyncBeforeWriting
                | Error::Class(_),
            ) => {}
            Err(error) => return Err(error),
        }
        // Body keys owed to members admitted "from now on"
        // (admission.md, "Top-ups").
        match self.top_up(space).await {
            Ok(_)
            | Err(
                Error::UnknownSpace
                | Error::NotAllowed(_)
                | Error::SyncBeforeWriting
                | Error::Class(_),
            ) => {}
            Err(error) => return Err(error),
        }
        // Snapshots settled, used and collected; restores of false
        // ones (units.md, "Checking, using and settling a snapshot").
        match self.collect(space).await {
            Ok(_) | Err(Error::UnknownSpace | Error::NotAllowed(_)) => {}
            Err(error) => return Err(error),
        }
        match self.restore_compactions(space).await {
            Ok(_)
            | Err(
                Error::UnknownSpace
                | Error::NotAllowed(_)
                | Error::SyncBeforeWriting
                | Error::Class(_),
            ) => {}
            Err(error) => return Err(error),
        }
        // Live ephemeral slots published again under a new state
        // (ext-ephemeral.md, "Sending").
        #[cfg(feature = "ephemeral")]
        let _ = self.republish_slots(space, false).await;
        // Members due by their leave requests (admission.md, 3.17
        // Leave requests), and with ext-guests.md guests due by their
        // session's expiry.
        match self.act_on_leave_requests(space).await {
            Ok(_) | Err(Error::UnknownSpace | Error::NotAllowed(_) | Error::Class(_)) => {}
            Err(error) => return Err(error),
        }
        // A restricted space's mirrors of its parent's removals, and the
        // late writes of moved documents (ext-restricted-spaces.md).
        #[cfg(feature = "ext-restricted-spaces")]
        {
            match self.mirror_parent(space).await {
                Ok(_) | Err(Error::UnknownSpace | Error::NotAllowed(_)) => {}
                Err(error) => return Err(error),
            }
            match self.mirror_administrators(space).await {
                Ok(_) | Err(Error::UnknownSpace | Error::NotAllowed(_)) => {}
                Err(error) => return Err(error),
            }
            match self.reapply_late_writes(space).await {
                Ok(_) | Err(Error::UnknownSpace | Error::NotAllowed(_)) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    /// The renewed principals of a rotation of `space`: each principal in
    /// force, except that a granted space owing a response is noticed at
    /// its current grant rotation; with the notices and refs that takes.
    pub(crate) fn renewed_principals(
        &self,
        state: &State,
        space: &EventId,
        owed: &[Owed],
    ) -> Result<(Vec<SpacePrincipal>, Vec<Notice>, Vec<Ref>)> {
        let replica = state.replicas.get(space).ok_or(Error::UnknownSpace)?;
        let mut principals = Vec::new();
        let mut notices = Vec::new();
        let mut refs = Vec::new();
        let renewed: BTreeSet<EventId> = owed.iter().map(|o| o.granted).collect();
        for (t, r, public, level) in replica.sealed_principals() {
            if renewed.contains(t) {
                continue;
            }
            principals.push(SpacePrincipal {
                space: *t,
                rotation: *r,
                public: public.clone(),
                writes: *level >= Level::Write,
            });
        }
        for o in owed {
            if o.list {
                // A revocation's response names the list's heads, which
                // hold it in their past.
                if let Some(list) = state.lists.get(&o.granted.0) {
                    refs.extend(
                        list.heads()
                            .into_iter()
                            .map(|id| Ref { log: o.granted, id }),
                    );
                }
                continue;
            }
            if o.retires {
                // The notice of a principal it retires, which its refs make
                // stale (keys.md, 3.4, check 4): it admits nothing, and
                // covers the refs (keys.md, 3.3, step 8). With none in
                // force but C's grant rotation's, the rotation is owed for
                // an earlier principal already out of force: it names
                // nothing of C and carries no notice for it.
                let Some((_, retired, public, _)) = replica
                    .principals()
                    .iter()
                    .find(|(t, r, ..)| *t == o.granted && *r != o.rotation)
                else {
                    continue;
                };
                notices.push(Notice {
                    space: o.granted,
                    rotation: *retired,
                    public: public.clone(),
                    from_now_on: false,
                });
                refs.push(Ref {
                    log: o.granted,
                    id: o.rotation,
                });
                continue;
            }
            let (notice, _) = self.notice_of(state, &o.granted)?;
            principals.push(SpacePrincipal {
                space: o.granted,
                rotation: notice.rotation,
                public: notice.public.clone(),
                writes: o.level >= Level::Write,
            });
            refs.push(Ref {
                log: o.granted,
                id: o.rotation,
            });
            notices.push(notice);
        }
        refs.sort_by_key(|a| (a.log.0, a.id.0));
        refs.dedup();
        Ok((principals, notices, refs))
    }

    /// Signs a rotation of `space` that heals both graphs and answers
    /// every response owed that this device can make: a grant rotation
    /// that links back to the state it heals, or carries the gap records
    /// of a break.
    pub(crate) async fn rotate(
        &self,
        state: &mut State,
        space: EventId,
        owed: &[Owed],
        breaks: bool,
    ) -> Result<EventId> {
        // A key change after a waiting checkpoint may be this device's vote:
        // its own removals beside it go first (roster.md, 3.15.7, "Work
        // concurrent with a checkpoint").
        Box::pin(self.resign_beside_locked(state, space)).await?;
        self.publish_own_list_before_rotation(state, space, |engine, state| {
            engine.renewed_principals(state, &space, owed).map(|_| ())
        })
        .await?;
        let replica = state.replicas.get(&space).ok_or(Error::UnknownSpace)?;
        let (principals, notices, refs) = self.renewed_principals(state, &space, owed)?;
        // A response that rotates is a grant rotation; a heal is one when
        // its author propagates (keys.md, "Checks against the event and its
        // place", steps 5 to 7; "Healing").
        let grant_rotation = replica.propagates(&self.device_id()) && Self::draws_grant(replica);
        self.seal_check(state, &space).await?;
        let replica = state.replicas.get(&space).ok_or(Error::UnknownSpace)?;
        let (seq, prev) = Self::next(state, &space, &self.device_id());
        let parents = replica.parents(prev);
        let cuts = replica.cuts_for(&parents)?;
        let signed = writer::space_event(
            self.platform(),
            self.signer(),
            SpaceEventPlan {
                space,
                seq,
                prev,
                parents,
                cuts,
                checkpoint: None,
                changes: None,
                sealing: Sealing::Rotate {
                    fresh: writer::Fresh::draw(self.platform())?,
                    is_break: breaks,
                    grant_rotation,
                    recipients: self.recipients_after(replica, &[], &state.lists, &state.replicas),
                    removed: Vec::new(),
                    previous: Self::held_state(replica).ok(),
                    previous_grant: Self::held_grant(replica),
                },
                refs,
                twin: None,
                notices,
                principals,
                grantless: !Self::draws_grant(replica),
            },
        )?;
        let rotation = signed.fresh.as_ref().map(|fresh| RotationSecrets {
            content: Some(fresh.content.clone()),
            upload: Some(fresh.upload.clone()),
            grant: signed.grant_rotation.then(|| fresh.grant.clone()),
        });
        self.commit_own(state, space, &signed.signed, rotation)
            .await
    }

    /// Signs a response that only delivers: a notice for each granted
    /// space's current grant rotation, and a space wrap of the current
    /// state to it, sealed under the current state.
    async fn deliver_responses(
        &self,
        state: &mut State,
        space: EventId,
        owed: &[Owed],
    ) -> Result<EventId> {
        Box::pin(self.resign_beside_locked(state, space)).await?;
        self.publish_own_lists(state, space).await?;
        self.seal_check(state, &space).await?;
        let replica = state.replicas.get(&space).ok_or(Error::UnknownSpace)?;
        let held = Self::held_state(replica)?;
        let grant = Self::held_grant(replica).ok_or(Error::NotAllowed(
            "the device lacks the current grant state",
        ))?;
        let (principals, notices, refs) = self.renewed_principals(state, &space, owed)?;
        let renewed: BTreeSet<EventId> = owed.iter().map(|o| o.granted).collect();
        let principals = principals
            .into_iter()
            .filter(|p| renewed.contains(&p.space))
            .collect();
        let (seq, prev) = Self::next(state, &space, &self.device_id());
        let parents = replica.parents(prev);
        let cuts = replica.cuts_for(&parents)?;
        let signed = writer::space_event(
            self.platform(),
            self.signer(),
            SpaceEventPlan {
                space,
                seq,
                prev,
                parents,
                cuts,
                checkpoint: None,
                changes: None,
                sealing: Sealing::Under {
                    state: held,
                    grant: Some(grant),
                    recipients: Vec::new(),
                    others: Vec::new(),
                },
                refs,
                twin: None,
                notices,
                principals,
                grantless: !Self::draws_grant(replica),
            },
        )?;
        self.commit_own(state, space, &signed.signed, None).await
    }
}

/// Whether a grant rotation of a granted space is a break: its grant
/// commitment is the "from now on" one.
fn breaks_at(replica: &crate::replica::Replica, rotation: &EventId) -> bool {
    let Some(seed) = replica.secrets_of(rotation).and_then(|s| s.grant.clone()) else {
        return false;
    };
    let key = frasil_keys::derive::GrantKey::derive(&seed);
    replica
        .event(*rotation)
        .and_then(crate::replica::visible)
        .and_then(|v| v.rotation().map(|r| r.grant_commitment))
        == Some(key.commitment(true))
}

/// The devices each granted person's list added, as this device holds the
/// list, whose `add` the space's list copies lack, other than this device:
/// the space has not reached them. A device the list's copies in the space
/// already add was reached with them.
fn list_additions(state: &State, space: &EventId, me: &DeviceId) -> Vec<ListAdditions> {
    let Some(replica) = state.replicas.get(space) else {
        return Vec::new();
    };
    let held = replica.list_copies_held();
    let mut out = Vec::new();
    for (member, membership) in replica.roster().members_in() {
        if member.kind != MemberType::Person {
            continue;
        }
        let Some(list) = state.lists.get(&member.id) else {
            continue;
        };
        let merged = list.merge();
        let mut recipients = Vec::new();
        let mut adds = Vec::new();
        for recipient in crate::device::person_recipients(
            &member.id,
            membership.level,
            &state.lists,
            Some(replica),
        ) {
            let device = recipient.keys.device_id();
            if device == *me {
                continue;
            }
            let Some(add) = merged.active(&device).and_then(|m| m.adds.first().copied()) else {
                continue;
            };
            if held.contains(&add) {
                continue;
            }
            adds.push(add);
            recipients.push(recipient);
        }
        if !recipients.is_empty() {
            out.push(ListAdditions {
                person: member.id,
                level: membership.level,
                recipients,
                adds,
            });
        }
    }
    out
}

/// Whom a key event that delivers a lacking state wraps for (keys.md,
/// "Deliveries", items 1 and 2): every device of `lacking.recipients`, as
/// `all`, the space's recipients now, give their keys and seeds, so that
/// every replica counts it for all (`crate::healing`). Where those are
/// more than one key event's wraps, the devices that lack the state alone,
/// as many as fit: no replica counts that delivery, and this device does
/// not repeat it while it runs. None where no recipient is left.
fn delivery_recipients(
    lacking: &crate::healing::Lacking,
    all: Vec<writer::Recipient>,
) -> Vec<writer::Recipient> {
    let limit = frasil_keys::limits::MAX_WRAPS_PER_EVENT;
    let to: BTreeSet<[u8; 32]> = lacking.recipients.iter().copied().collect();
    let full: Vec<writer::Recipient> = all
        .into_iter()
        .filter(|r| to.contains(&r.keys.device_id().0))
        .collect();
    if full.len() <= limit {
        return full;
    }
    let lacks: BTreeSet<[u8; 32]> = lacking.devices.iter().copied().collect();
    full.into_iter()
        .filter(|r| lacks.contains(&r.keys.device_id().0))
        .take(limit)
        .collect()
}

/// A delivery upkeep planned: whether it is of the current state; each
/// state with the key of its lack; whom the key event wraps for; the space
/// principals it seals a space wrap to.
type Planned = (
    bool,
    Vec<(Vec<u8>, frasil_keys::RotationSet)>,
    Vec<writer::Recipient>,
    Vec<SpacePrincipal>,
);

/// The space principals in force that a lack names, each with the grant
/// key its notice names, as a delivery seals space wraps to them (keys.md,
/// 3.13 Deliveries, items 1 and 2).
fn principal_recipients(
    replica: &crate::replica::Replica,
    lacking: &crate::healing::Lacking,
) -> Vec<SpacePrincipal> {
    replica
        .sealed_principals()
        .filter(|(t, r, ..)| {
            lacking
                .principals
                .iter()
                .any(|p| p.space == *t && p.rotation == *r)
        })
        .map(|(t, r, public, level)| SpacePrincipal {
            space: *t,
            rotation: *r,
            public: public.clone(),
            writes: *level >= Level::Write,
        })
        .collect()
}

/// Whether two deliveries seal space wraps to the same principals.
fn same_principals(a: &[SpacePrincipal], b: &[SpacePrincipal]) -> bool {
    a.len() == b.len()
        && a.iter()
            .zip(b)
            .all(|(a, b)| a.space == b.space && a.rotation == b.rotation && a.writes == b.writes)
}

/// The key that names a lack: its state's trigger, then the devices that
/// lack it.
fn lack_key(lacking: &crate::healing::Lacking) -> Vec<u8> {
    let mut key = crate::healing::trigger(&lacking.state);
    key.extend(lacking.devices.iter().flatten());
    key
}

/// Whether two deliveries wrap for the same devices with the same seeds.
fn same_recipients(a: &[writer::Recipient], b: &[writer::Recipient]) -> bool {
    a.len() == b.len()
        && a.iter().zip(b).all(|(a, b)| {
            a.keys.device_id() == b.keys.device_id()
                && a.writes == b.writes
                && a.propagates == b.propagates
        })
}

/// A wrap of a state other than the current one carries the upload seed
/// only when its recipient's level writes, an invite key's too, which
/// receives it with the current state whatever its level (keys.md,
/// "Deliveries"; ext-invite-links.md, "Keys", receipt).
#[cfg(feature = "ext-invite-links")]
fn earlier_state_seeds(replica: &crate::replica::Replica, recipients: &mut [writer::Recipient]) {
    let invites: std::collections::BTreeMap<[u8; 32], Level> = replica
        .roster()
        .members_in()
        .filter(|(member, _)| member.kind == MemberType::Invite)
        .map(|(member, state)| (member.id, state.level))
        .collect();
    for recipient in recipients {
        if let Some(level) = invites.get(&recipient.keys.device_id().0) {
            recipient.writes = *level >= Level::Write;
        }
    }
}

#[cfg(not(feature = "ext-invite-links"))]
fn earlier_state_seeds(_replica: &crate::replica::Replica, _recipients: &mut [writer::Recipient]) {}
