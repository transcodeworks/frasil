//! What the past before a checkpoint tells of its states (keys.md, "Keys
//! after a checkpoint", "States before the checkpoint"): whom each stretch
//! of the chain in effect entitled to them, and which devices its
//! deliveries reached.
//!
//! A member of a checkpoint's record is entitled to the states before the
//! checkpoint that its past entitled it to, by "Entitlement and the link
//! gate" over that past. Only a replica that holds that past can tell. It
//! reads each stretch as the view that judges the stretch's events
//! (roster.md, "The world after a checkpoint", "Verdicts") and keeps, for
//! each, a [`StretchPast`]; [`Past`] joins them, the first stretch first.

use super::graph::{KeyGraph, Member};
use super::holdings::Holdings;
use super::view::{History, Standing};
use super::{Kind, Unreached};
use frasil_keys::RotationSet;
use std::collections::{BTreeMap, BTreeSet};

/// What one stretch of the chain in effect before its last checkpoint
/// tells of its content states.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StretchPast<D, M> {
    /// Its states.
    states: BTreeSet<RotationSet>,
    /// The members entitled to each state for good
    /// ([`KeyGraph::entitled_for_good`]).
    for_good: BTreeMap<RotationSet, BTreeSet<M>>,
    /// The members entitled to each state only while a grant concurrent
    /// with it stays in force.
    while_in: BTreeMap<RotationSet, BTreeSet<M>>,
    /// The members a valid event of the stretch other than its root grants
    /// "with history": each state of an earlier stretch precedes that
    /// grant.
    granted: BTreeSet<M>,
    /// The members still in, at the end of the stretch, with what its root
    /// gave them: no valid event of the stretch removed them or granted
    /// them again.
    stays: BTreeSet<M>,
    /// The states each device derives from the stretch's own artifacts,
    /// states of earlier stretches that it delivered among them.
    held: BTreeMap<D, BTreeSet<RotationSet>>,
}

impl<D, M> Default for StretchPast<D, M> {
    fn default() -> Self {
        Self {
            states: BTreeSet::new(),
            for_good: BTreeMap::new(),
            while_in: BTreeMap::new(),
            granted: BTreeSet::new(),
            stays: BTreeSet::new(),
            held: BTreeMap::new(),
        }
    }
}

impl<D: Ord + Clone, M: Ord + Clone> StretchPast<D, M> {
    /// What a stretch tells: `graph` is the key graph of the view that
    /// judges its events, `holdings` what its artifacts give, and `states`
    /// its content states ([`Unreached::whole`]).
    pub fn of<H: History<Device = D, Member = M>>(
        graph: &KeyGraph<'_, H>,
        holdings: &Holdings<D>,
        states: &Unreached,
    ) -> Self {
        let root = graph.history().genesis();
        let rooted = graph.history().world_root().is_some();
        // Every member an event of the stretch grants: one that left
        // within it was still entitled to the states of its time in.
        let mut members: BTreeSet<M> = BTreeSet::new();
        let mut granted = BTreeSet::new();
        for &id in graph.events() {
            let valid = graph.valid().contains(&id);
            for grant in &graph.facts(id).grants {
                members.insert(grant.member.clone());
                if valid && id != root && grant.with_history {
                    granted.insert(grant.member.clone());
                }
            }
        }
        // And every member the root holds: a checkpoint's record gives its
        // members with no grant of its own.
        let at_root = graph.roster_at(&BTreeSet::from([root]));
        members.extend(at_root.keys().filter_map(|member| match member {
            Member::Roster(m) => Some(m.clone()),
            Member::Principal(_) => None,
        }));
        let now = graph.members(Kind::Content);
        let stays = now
            .iter()
            .filter(|(_, state)| rooted && state.grants.contains(&root))
            .filter_map(|(member, _)| match member {
                Member::Roster(m) => Some(m.clone()),
                Member::Principal(_) => None,
            })
            .collect();
        let mut for_good: BTreeMap<RotationSet, BTreeSet<M>> = BTreeMap::new();
        let mut while_in: BTreeMap<RotationSet, BTreeSet<M>> = BTreeMap::new();
        for state in states.states() {
            for m in &members {
                let member = Member::Roster(m.clone());
                if graph.entitled_for_good(&member, state, Kind::Content) {
                    for_good.entry(state.clone()).or_default().insert(m.clone());
                } else if graph.entitled(&member, state, Kind::Content) {
                    while_in.entry(state.clone()).or_default().insert(m.clone());
                }
            }
        }
        let held = holdings
            .holders()
            .into_iter()
            .map(|device| {
                let reach = holdings.reach(std::iter::once(&device));
                (device, reach)
            })
            .collect();
        Self {
            states: states.states().clone(),
            for_good,
            while_in,
            granted,
            stays,
            held,
        }
    }

    fn names(&self, state: &RotationSet) -> bool {
        self.states.contains(state)
    }
}

/// What the stretches of the chain in effect before its last checkpoint
/// tell, the first stretch first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Past<D, M> {
    stretches: Vec<StretchPast<D, M>>,
}

impl<D, M> Default for Past<D, M> {
    fn default() -> Self {
        Self {
            stretches: Vec::new(),
        }
    }
}

impl<D: Ord + Clone, M: Ord + Clone> Past<D, M> {
    /// Adds the stretch after those added so far.
    pub fn push(&mut self, stretch: StretchPast<D, M>) {
        self.stretches.push(stretch);
    }

    /// The number of stretches.
    pub fn len(&self) -> usize {
        self.stretches.len()
    }

    /// Whether it holds no stretch.
    pub fn is_empty(&self) -> bool {
        self.stretches.is_empty()
    }

    /// How these stretches entitled `member` to `state`, a state before
    /// the checkpoint that follows them:
    ///
    /// - for good, when the stretch that holds the state did, or a later
    ///   stretch grants the member "with history": every state of an
    ///   earlier stretch precedes that grant;
    /// - while in, when the stretch that holds the state entitled it only
    ///   while a grant stays in force, and the member stayed in, in each
    ///   later stretch, with what that stretch's root gave it;
    /// - not at all otherwise.
    ///
    /// A state that no stretch holds is one of a past this replica forgot:
    /// only a "with history" grant in a stretch it holds, which every such
    /// state precedes, entitles a member to it.
    pub fn standing(&self, member: &M, state: &RotationSet) -> Option<Standing> {
        // A checkpoint's own state is named by the stretch it ends and by
        // the stretch it roots, which judges it: the later one.
        let at = self.stretches.iter().rposition(|s| s.names(state));
        let later = &self.stretches[at.map_or(0, |at| at + 1)..];
        let own = at.map(|at| &self.stretches[at]);
        let holds = |map: &BTreeMap<RotationSet, BTreeSet<M>>| {
            map.get(state)
                .is_some_and(|members| members.contains(member))
        };
        if own.is_some_and(|s| holds(&s.for_good))
            || later.iter().any(|s| s.granted.contains(member))
        {
            return Some(Standing::ForGood);
        }
        (own.is_some_and(|s| holds(&s.while_in)) && later.iter().all(|s| s.stays.contains(member)))
            .then_some(Standing::WhileIn)
    }

    /// The states `device` derives from the artifacts of stretch `index`,
    /// counted from the first.
    pub fn held(&self, index: usize, device: &D) -> Option<&BTreeSet<RotationSet>> {
        self.stretches.get(index)?.held.get(device)
    }
}
