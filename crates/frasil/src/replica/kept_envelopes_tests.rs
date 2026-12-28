//! Which checkpoint envelopes of the forgotten past a replica keeps
//! (roster.md, 3.15.6, "What must be kept" and "Starting from a
//! checkpoint"): a newcomer keeps what a replica that forgot under the same
//! checkpoint, holding the same events, keeps, and a replica opened again
//! keeps what it kept, so that the cuts check reads the same everywhere and
//! a restart alone changes nothing.
//!
//! The scene: `k` is a checkpoint of the kept checkpoint `c`'s past that
//! `c`'s cuts do not reach, since `hides`, which declares none, lies between
//! them. `late`, beside `c`, rests on `giver`, which gave it `k`; `after`
//! rests on `late` and `c`.

use super::*;
use frasil_crypto::schemes::{Scheme, Signer};
use frasil_events::cuts::CutsCheck;

fn signer(n: u8) -> Signer {
    Signer::from_seeds(&[n; 32], &[n.wrapping_add(50); 32], None)
}

#[allow(clippy::too_many_arguments)]
fn signed(
    signer: &Signer,
    kind: u8,
    log: Option<EventId>,
    seq: u64,
    prev: Option<EventId>,
    parents: &[EventId],
    cuts: &[EventId],
) -> Event {
    let mut cuts = cuts.to_vec();
    cuts.sort();
    let envelope = frasil_events::Envelope {
        kind,
        log,
        ed: *signer.identity_key(),
        kc: *signer.kc(),
        seq,
        prev,
        parents: parents.to_vec(),
        cuts,
        body: seq.to_be_bytes().to_vec(),
        scheme: if kind == kind::UNIT {
            Scheme::Ed25519
        } else {
            Scheme::Hybrid
        },
    };
    frasil_events::decode(&envelope.sign(signer)).unwrap()
}

struct Scene {
    genesis: Event,
    k: Event,
    giver: Event,
    hides: Event,
    c: Event,
    late: Event,
    after: Event,
    /// An event on `late` and `c` that declares `c` alone.
    short: Event,
}

fn scene() -> Scene {
    let a = signer(1);
    let b = signer(2);
    let genesis = signed(&a, kind::SPACE, None, 1, None, &[], &[]);
    let space = Some(genesis.id());
    let k = signed(
        &a,
        kind::SPACE,
        space,
        2,
        Some(genesis.id()),
        &[genesis.id()],
        &[],
    );
    let giver = signed(
        &a,
        kind::SPACE,
        space,
        3,
        Some(k.id()),
        &[k.id()],
        &[k.id()],
    );
    let hides = signed(
        &a,
        kind::UNIT,
        space,
        4,
        Some(giver.id()),
        &[giver.id()],
        &[],
    );
    let c = signed(
        &a,
        kind::SPACE,
        space,
        5,
        Some(hides.id()),
        &[hides.id()],
        &[],
    );
    let late = signed(&b, kind::UNIT, space, 1, None, &[giver.id()], &[k.id()]);
    let after = signed(
        &b,
        kind::UNIT,
        space,
        2,
        Some(late.id()),
        &[late.id(), c.id()],
        &[k.id(), c.id()],
    );
    let short = signed(
        &b,
        kind::UNIT,
        space,
        2,
        Some(late.id()),
        &[late.id(), c.id()],
        &[c.id()],
    );
    Scene {
        genesis,
        k,
        giver,
        hides,
        c,
        late,
        after,
        short,
    }
}

/// Whether the replica keeps `k`'s envelope, and whether it holds it aside.
fn keeps_k(replica: &Replica, s: &Scene) -> (bool, bool) {
    let log = replica.log().unwrap();
    (
        log.kept_envelope_of(s.k.id()).is_some(),
        replica.checkpoints.handed.contains_key(&s.k.id()),
    )
}

/// The cuts check of `late`, `after` and `short` in the replica's log, as
/// a replica that holds everything judges them: correct, correct, void.
fn judges_as_a_full_replica(replica: &Replica, s: &Scene, case: &str) {
    let checkpoints: BTreeSet<EventId> = [s.k.id(), s.c.id()].into();
    let log = replica.log().unwrap();
    assert_eq!(
        log.check_cuts(&checkpoints, &s.late),
        CutsCheck::Correct,
        "{case}: late"
    );
    assert_eq!(
        frasil_events::cuts::hands_down(log, &checkpoints, s.late.id()),
        Ok(vec![s.k.id()]),
        "{case}: late hands down k"
    );
    assert_eq!(
        log.check_cuts(&checkpoints, &s.after),
        CutsCheck::Correct,
        "{case}: after"
    );
    assert_eq!(
        log.check_cuts(&checkpoints, &s.short),
        CutsCheck::Bad,
        "{case}: short"
    );
}

/// A full log of the scene, for what a replica that holds everything
/// reads.
fn full_log(s: &Scene) -> Log {
    let mut log = Log::new(s.genesis.clone()).unwrap();
    for event in [&s.k, &s.giver, &s.hides, &s.c, &s.late] {
        log.place(event.clone()).unwrap();
    }
    log
}

/// A newcomer starting from `c`, handed `k`'s envelope, holding the
/// events the peer serves: `c` and `late`, their dropped parents answered
/// `Missing`.
fn newcomer(s: &Scene) -> Replica {
    let mut n = Replica::new(s.genesis.id());
    n.start_from_checkpoint(s.c.id(), [0; 32], vec![s.k.clone()]);
    n.place(vec![s.genesis.clone(), s.c.clone(), s.late.clone()]);
    n.drop_truncated(&[s.hides.id(), s.giver.id()]);
    n.place(vec![]);
    n
}

/// What a replica that holds everything reads of the scene: the three
/// verdicts the others are held to.
#[test]
fn a_full_replica_reads_the_scene() {
    let s = scene();
    let checkpoints: BTreeSet<EventId> = [s.k.id(), s.c.id()].into();
    let mut log = full_log(&s);
    assert_eq!(log.check_cuts(&checkpoints, &s.late), CutsCheck::Correct);
    log.place(s.after.clone()).unwrap();
    assert_eq!(log.check_cuts(&checkpoints, &s.after), CutsCheck::Correct);
    assert_eq!(log.check_cuts(&checkpoints, &s.short), CutsCheck::Bad);
    // c's cuts do not reach k.
    assert_eq!(log.cuts_reach(s.c.id()), Ok(BTreeSet::new()));
}

/// A newcomer keeps a handed envelope that an event beside its checkpoint
/// declares, as a replica that forgot under that checkpoint keeps it for
/// that event, before any event after the checkpoint declares it, and
/// judges as a full replica.
#[test]
fn a_newcomer_keeps_an_envelope_an_event_beside_its_checkpoint_declares() {
    let s = scene();
    let n = newcomer(&s);
    assert_eq!(keeps_k(&n, &s), (true, false));
    judges_as_a_full_replica(&n, &s, "newcomer");
}

/// A newcomer handed `k`, before it holds an event that declares it, holds
/// it aside, and the cuts check counts it for nothing; it keeps it once
/// `late` arrives.
#[test]
fn a_newcomer_holds_aside_an_envelope_nothing_it_holds_declares() {
    let s = scene();
    let mut n = Replica::new(s.genesis.id());
    n.start_from_checkpoint(s.c.id(), [0; 32], vec![s.k.clone()]);
    n.place(vec![s.genesis.clone(), s.c.clone()]);
    n.drop_truncated(&[s.hides.id()]);
    n.place(vec![]);
    assert!(n.log().unwrap().contains(s.c.id()));
    assert_eq!(keeps_k(&n, &s), (false, true));
    n.place(vec![s.late.clone()]);
    n.drop_truncated(&[s.giver.id()]);
    n.place(vec![]);
    assert_eq!(keeps_k(&n, &s), (true, false));
}

/// A newcomer opened again reads back the envelopes its store holds and
/// keeps the same, before and after it holds an event after its
/// checkpoint.
#[test]
fn a_newcomer_opened_again_keeps_what_it_kept() {
    let s = scene();
    let n = newcomer(&s);
    let state = n.checkpoint_state();
    assert_eq!(state.kept_envelopes, vec![s.k.signed()]);
    let mut again = Replica::new(s.genesis.id());
    again.restore_checkpoint_state(true, state);
    again.start_from_kept(s.c.id());
    again.place(vec![s.genesis.clone(), s.c.clone(), s.late.clone()]);
    again.take_restored_dropped();
    again.place(vec![]);
    assert_eq!(keeps_k(&again, &s), keeps_k(&n, &s));
    judges_as_a_full_replica(&again, &s, "newcomer opened again");
    again.place(vec![s.after.clone()]);
    assert_eq!(keeps_k(&again, &s), (true, false));
}

/// A replica that forgot under `c` kept `k`'s envelope, since `late`,
/// which it keeps, declares it, and its store holds it in state 6. Opened
/// again, it keeps it as it kept it, by no other rule: before it holds any
/// event beside or after `c`, with `late` alone, and with an event after
/// `c` that declares it.
#[test]
fn a_replica_that_forgot_opened_again_keeps_what_its_store_holds() {
    use frasil_store::checkpoint_state::{CheckpointState, Dropped};
    use frasil_store::tables::DroppedOrigin;
    let s = scene();
    let mut f = Replica::new(s.genesis.id());
    let mut dropped: Vec<Dropped> = [&s.k, &s.giver, &s.hides]
        .iter()
        .map(|event| Dropped {
            id: event.id().0,
            origin: DroppedOrigin::Held {
                kind: event.kind(),
                height: None,
            },
        })
        .collect();
    dropped.sort_by_key(|d| d.id);
    f.restore_checkpoint_state(
        true,
        CheckpointState {
            record_keys: Vec::new(),
            dropped,
            kept_envelopes: vec![s.k.signed()],
        },
    );
    f.set_forgotten(s.c.id(), BTreeMap::new());
    f.place(vec![s.genesis.clone(), s.c.clone()]);
    f.take_restored_dropped();
    f.place(vec![]);
    assert_eq!(keeps_k(&f, &s), (true, false), "c alone");
    f.place(vec![s.late.clone()]);
    assert_eq!(keeps_k(&f, &s), (true, false), "late");
    judges_as_a_full_replica(&f, &s, "forgot, opened again");
    f.place(vec![s.after.clone()]);
    assert_eq!(keeps_k(&f, &s), (true, false), "after");
    // Its store holds what it keeps, and nothing aside.
    assert_eq!(f.checkpoint_state().kept_envelopes, vec![s.k.signed()]);
}

/// A newcomer that starts from another checkpoint lets go of what the
/// first snapshot handed it, kept or held aside, unless the second hands
/// it again: its store deletes their records.
#[test]
fn a_newcomer_lets_go_of_what_an_earlier_snapshot_handed() {
    let s = scene();
    let mut n = newcomer(&s);
    assert_eq!(keeps_k(&n, &s), (true, false));
    // An envelope held aside: a space event nothing declares.
    n.start_from_checkpoint(s.c.id(), [0; 32], vec![s.giver.clone()]);
    assert!(n.checkpoints.handed.contains_key(&s.giver.id()));
    // Another checkpoint, whose snapshot hands nothing.
    n.start_from_checkpoint(s.late.id(), [1; 32], Vec::new());
    assert_eq!(keeps_k(&n, &s), (false, false));
    assert!(!n.checkpoints.handed.contains_key(&s.giver.id()));
    assert_eq!(
        n.released_envelopes(),
        BTreeSet::from([s.k.id(), s.giver.id()])
    );
    assert!(n.checkpoint_state().kept_envelopes.is_empty());
    // Handed again, it is no longer let go of.
    n.start_from_checkpoint(s.c.id(), [0; 32], vec![s.k.clone()]);
    assert_eq!(keeps_k(&n, &s), (true, false));
    assert_eq!(n.released_envelopes(), BTreeSet::from([s.giver.id()]));
}

/// A replica that holds everything, `late` included, and forgets under
/// `c` keeps `k`'s envelope, which `late` declares, and its store holds
/// it alone; it judges as a full replica, before and after it opens again.
#[test]
fn a_replica_that_forgets_keeps_an_envelope_an_event_it_keeps_declares() {
    let s = scene();
    let mut f = Replica::new(s.genesis.id());
    f.log = Some(full_log(&s));
    let part = frasil_space::CheckpointPart {
        epoch: 1,
        digest: [0; 32],
        size: 1,
        locator: [0; frasil_space::part::LOCATOR_BYTES],
    };
    f.checkpoints.facts.parts.insert(s.k.id(), part.clone());
    f.checkpoints.facts.parts.insert(s.c.id(), part);
    f.checkpoints.facts.chain = vec![s.k.id(), s.c.id()];
    f.checkpoints.records.insert(
        s.c.id(),
        std::sync::Arc::new(frasil_space::checkpoint_record::Record {
            epoch: 2,
            previous: Some(s.k.id()),
            members: Vec::new(),
            policy: frasil_space::Policy::default(),
            tips: BTreeMap::new(),
            forks: BTreeMap::new(),
            heard: Vec::new(),
        }),
    );
    assert!(f.forget_past(&BTreeSet::new()).is_some());
    let log = f.log().unwrap();
    assert!(log.is_dropped(s.giver.id()));
    assert_eq!(keeps_k(&f, &s), (true, false));
    judges_as_a_full_replica(&f, &s, "forgot");
    let state = f.checkpoint_state();
    assert_eq!(state.kept_envelopes, vec![s.k.signed()]);
}

/// A device tells, as it opens a space's log, that it forgot the log's
/// past by key 7 beside a `dropped` record of origin 1 (at-rest.md,
/// "Forgetting before a checkpoint"). With one, it keeps every envelope its
/// store holds, by no other rule; with key 7 and only records of origin 2,
/// it started from a checkpoint, and keeps what the rule for starting from
/// one keeps: nothing it holds declares `k`, which it holds aside.
#[test]
fn a_log_that_forgot_is_told_by_a_dropped_record_of_origin_1() {
    use frasil_store::checkpoint_state::{CheckpointState, Dropped};
    use frasil_store::tables::DroppedOrigin;
    let s = scene();
    for (origin, forgot, keeps) in [
        (
            DroppedOrigin::Held {
                kind: kind::UNIT,
                height: None,
            },
            true,
            (true, false),
        ),
        (DroppedOrigin::Missing, false, (false, true)),
    ] {
        let mut r = Replica::new(s.genesis.id());
        r.restore_checkpoint_state(
            true,
            CheckpointState {
                record_keys: Vec::new(),
                dropped: vec![Dropped {
                    id: s.hides.id().0,
                    origin,
                }],
                kept_envelopes: vec![s.k.signed()],
            },
        );
        assert_eq!(r.forgot_some(), forgot);
        if forgot {
            r.set_forgotten(s.c.id(), BTreeMap::new());
        } else {
            r.start_from_kept(s.c.id());
        }
        r.place(vec![s.genesis.clone(), s.c.clone()]);
        r.take_restored_dropped();
        r.place(vec![]);
        assert!(r.log().unwrap().contains(s.c.id()));
        assert_eq!(keeps_k(&r, &s), keeps, "{origin:?}");
    }
}

/// A replica that forgets decides as it forgets which envelopes of the
/// forgotten past it keeps (roster.md, 3.15.6, "What must be kept"): one
/// that nothing it keeps then declares it does not keep, and an event that
/// declares it and arrives later does not bring it back. Here it forgets
/// under `c` before `late` reaches it.
#[test]
fn a_replica_keeps_what_it_decided_as_it_forgot() {
    let s = scene();
    let mut log = Log::new(s.genesis.clone()).unwrap();
    for event in [&s.k, &s.giver, &s.hides, &s.c] {
        log.place(event.clone()).unwrap();
    }
    let mut f = Replica::new(s.genesis.id());
    f.log = Some(log);
    let part = frasil_space::CheckpointPart {
        epoch: 1,
        digest: [0; 32],
        size: 1,
        locator: [0; frasil_space::part::LOCATOR_BYTES],
    };
    f.checkpoints.facts.parts.insert(s.k.id(), part.clone());
    f.checkpoints.facts.parts.insert(s.c.id(), part);
    f.checkpoints.facts.chain = vec![s.k.id(), s.c.id()];
    f.checkpoints.records.insert(
        s.c.id(),
        std::sync::Arc::new(frasil_space::checkpoint_record::Record {
            epoch: 2,
            previous: Some(s.k.id()),
            members: Vec::new(),
            policy: frasil_space::Policy::default(),
            tips: BTreeMap::new(),
            forks: BTreeMap::new(),
            heard: Vec::new(),
        }),
    );
    assert!(f.forget_past(&BTreeSet::new()).is_some());
    assert!(f.log().unwrap().is_dropped(s.k.id()));
    assert_eq!(keeps_k(&f, &s), (false, false));
    assert!(f.checkpoint_state().kept_envelopes.is_empty());
    f.place(vec![s.late.clone()]);
    f.place(vec![s.after.clone()]);
    let log = f.log().unwrap();
    assert!(log.contains(s.late.id()) && log.contains(s.after.id()));
    assert_eq!(keeps_k(&f, &s), (false, false));
}
