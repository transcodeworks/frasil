//! Which stubs a compactor lists, and how a replica that holds a snapshot
//! unit's whole past checks them (units.md, 2.10 Stubs, 3.5 item 3 and 3.6
//! "Checking"): a stub carries the cuts its unit declares and stands only
//! for a unit that hands them all down; a unit that hands down none, or
//! whose reading waits, gets no stub and its parents of the cover are
//! stubbed in its place; a checker refuses a stub of a unit it reads to hand
//! down none, and cannot check while its reading waits.
//!
//! The scene, in one stream of writer `w`: `f` on the checkpoint `c`, `u`
//! on `f`, `v` on `u` and `c`. A unit of another stream names `u`, and the
//! snapshot unit names `v`, so both are boundary units of the cover
//! `{f, u, v}`. `u` declares `c` and, as the case says, an ID that names
//! nothing, which no parent gives, or the space event `s`, one of its
//! parents.

use super::*;
use crate::compaction::Checked;
use frasil_crypto::schemes::{Scheme, Signer};
use frasil_units::body::{Compacts, Cover};

fn signer(n: u8) -> Signer {
    Signer::from_seeds(&[n; 32], &[n.wrapping_add(50); 32], None)
}

fn space_event(signer: &Signer, log: Option<EventId>, seq: u64, parents: &[EventId]) -> Event {
    let envelope = frasil_events::Envelope {
        kind: kind::SPACE,
        log,
        ed: *signer.identity_key(),
        kc: *signer.kc(),
        seq,
        prev: None,
        parents: parents.to_vec(),
        cuts: Vec::new(),
        body: seq.to_be_bytes().to_vec(),
        scheme: Scheme::Hybrid,
    };
    frasil_events::decode(&envelope.sign(signer)).unwrap()
}

const STREAM: StreamId = [0x51; 16];
const OTHER: StreamId = [0x52; 16];
const OBJECT: [u8; 64] = [0x0b; 64];
const NOWHERE: EventId = EventId([0xEE; 32]);

#[allow(clippy::too_many_arguments)]
fn unit(
    signer: &Signer,
    space: EventId,
    stream: StreamId,
    seq: u64,
    prev: Option<EventId>,
    others: &[EventId],
    compacts: Option<Compacts>,
    cuts: &[EventId],
) -> Event {
    let mut parents = others.to_vec();
    parents.extend(prev);
    parents.sort();
    parents.dedup();
    let mut cuts = cuts.to_vec();
    cuts.sort();
    let draft = frasil_units::unit::Draft {
        log: space,
        seq,
        prev,
        parents,
        scheme: Scheme::Ed25519,
        stream,
        key_reference: frasil_keys::RotationSet::new(vec![space]).unwrap().encode(),
        stream_prev: prev,
        objects: if compacts.is_some() {
            vec![OBJECT]
        } else {
            Vec::new()
        },
        compacts,
        supersedes: Vec::new(),
    };
    let signed = draft
        .write_with_cuts(signer, &[7; 32], b"content", &[seq as u8; 24], &cuts)
        .signed;
    frasil_events::decode(&signed).unwrap()
}

/// What `u` declares besides `c`.
#[derive(Clone, Copy)]
enum Declares {
    /// An ID that names nothing.
    Nowhere,
    /// The space event `s`, one of its parents.
    S,
}

struct Scene {
    c: EventId,
    s: EventId,
    f: EventId,
    u: EventId,
    v: EventId,
    replica: Replica,
}

impl Scene {
    fn new(declares: Declares) -> Self {
        let a = signer(1);
        let w = signer(2);
        let genesis = space_event(&a, None, 1, &[]);
        let space = genesis.id();
        let c = space_event(&signer(6), Some(space), 1, &[space]);
        let s = space_event(&signer(3), Some(space), 1, &[space]);
        let f = unit(&w, space, STREAM, 1, None, &[c.id()], None, &[c.id()]);
        let u = match declares {
            Declares::Nowhere => unit(
                &w,
                space,
                STREAM,
                2,
                Some(f.id()),
                &[],
                None,
                &[c.id(), NOWHERE],
            ),
            Declares::S => unit(
                &w,
                space,
                STREAM,
                2,
                Some(f.id()),
                &[s.id()],
                None,
                &[c.id(), s.id()],
            ),
        };
        let v = unit(
            &w,
            space,
            STREAM,
            3,
            Some(u.id()),
            &[c.id()],
            None,
            &[c.id()],
        );
        let x = unit(&signer(4), space, OTHER, 1, None, &[u.id()], None, &[]);
        let mut log = Log::new(genesis.clone()).unwrap();
        for event in [&c, &s, &f, &u, &v, &x] {
            assert!(matches!(
                log.place(event.clone()).unwrap(),
                frasil_events::Placement::Placed(_)
            ));
        }
        let mut replica = Replica::new(space);
        replica.log = Some(log);
        let mut scene = Self {
            c: c.id(),
            s: s.id(),
            f: f.id(),
            u: u.id(),
            v: v.id(),
            replica,
        };
        scene.opens(c.id());
        scene
    }

    /// The replica opens `id` and finds it a checkpoint.
    fn opens(&mut self, id: EventId) {
        self.replica.checkpoints.facts.parts.insert(
            id,
            frasil_space::CheckpointPart {
                epoch: 1,
                digest: [0; 32],
                size: 1,
                locator: [0; frasil_space::part::LOCATOR_BYTES],
            },
        );
    }

    fn log(&self) -> &Log {
        self.replica.log().unwrap()
    }

    fn cover(&self) -> BTreeSet<EventId> {
        [self.f, self.u, self.v].into()
    }

    /// The stubs this replica lists as a compactor of the cover.
    fn listed(&self) -> Vec<EventId> {
        crate::compaction::standing_stubs(self.log(), &self.cover(), &[self.v], &[], |event| {
            self.replica.hands_down_all(event) == Some(true)
        })
        .into_iter()
        .map(|stub| stub.id)
        .collect()
    }

    fn stub(&self, id: EventId) -> frasil_units::Stub {
        frasil_units::compaction::stub_of(self.log(), id).unwrap()
    }

    /// This replica's check of a snapshot unit of the cover that carries
    /// `stubs`.
    fn check(&self, stubs: Vec<frasil_units::Stub>) -> Option<Checked> {
        let w = signer(2);
        let space = self.replica.space();
        let snapshot = unit(
            &w,
            space,
            STREAM,
            4,
            Some(self.v),
            &[],
            Some(Compacts {
                object: OBJECT,
                covers: vec![Cover {
                    writer: *w.device_id(),
                    unit: self.v,
                }],
                stubs,
            }),
            &[self.c],
        );
        let unit = frasil_units::Unit::from_event(snapshot.clone()).unwrap();
        crate::compaction::check(
            self.log(),
            &self.replica.checkpoint_reader(),
            &unit,
            snapshot.parents(),
        )
    }
}

fn sorted(mut ids: Vec<EventId>) -> Vec<EventId> {
    ids.sort();
    ids
}

/// A compactor lists no stub of `u`, which hands down none of its cuts, and
/// lists one of `f`, the unit of the cover `u` names, in its place.
#[test]
fn a_compactor_stubs_the_parents_of_a_unit_that_hands_down_nothing_in_its_place() {
    let s = Scene::new(Declares::Nowhere);
    assert_eq!(
        s.replica.hands_down_all(s.log().event(s.u).unwrap()),
        Some(false)
    );
    assert_eq!(s.listed(), sorted(vec![s.f, s.v]));
}

/// While the replica has not opened `s`, which `u` declares and names, its
/// reading of `u` waits: it lists no stub of `u` and goes on. Once it reads
/// `s` as no checkpoint `u` hands down nothing; read as a checkpoint, `u`
/// hands down all and is stubbed.
#[test]
fn a_compactor_lists_no_stub_of_a_unit_whose_reading_waits() {
    let mut s = Scene::new(Declares::S);
    s.replica.unread_bodies.insert(s.s);
    assert_eq!(s.replica.hands_down_all(s.log().event(s.u).unwrap()), None);
    assert_eq!(s.listed(), sorted(vec![s.f, s.v]));
    s.replica.unread_bodies.clear();
    assert_eq!(
        s.replica.hands_down_all(s.log().event(s.u).unwrap()),
        Some(false)
    );
    assert_eq!(s.listed(), sorted(vec![s.f, s.v]));
    s.opens(s.s);
    assert_eq!(
        s.replica.hands_down_all(s.log().event(s.u).unwrap()),
        Some(true)
    );
    assert_eq!(s.listed(), sorted(vec![s.u, s.v]));
}

/// A replica that holds the whole past refuses a snapshot unit that stubs
/// `u`, which hands down none of its cuts, whether the stub carries what
/// `u` declares or nothing, and passes the one the compactor lists.
#[test]
fn a_checker_refuses_a_stub_of_a_unit_that_hands_down_nothing() {
    let s = Scene::new(Declares::Nowhere);
    assert_eq!(
        s.check(vec![s.stub(s.f), s.stub(s.v)]),
        Some(Checked::Passed)
    );
    assert_eq!(
        s.check(vec![s.stub(s.u), s.stub(s.v)]),
        Some(Checked::Failed)
    );
    let none = frasil_units::Stub {
        cuts: frasil_events::Cuts::NONE,
        ..s.stub(s.u)
    };
    assert_eq!(s.check(vec![none, s.stub(s.v)]), Some(Checked::Failed));
}

/// Two compactors, one that reads `s` as a checkpoint and one that has not
/// opened it, list the same stubs where both list one: the first stubs
/// `u`, the second `f` in its place. A checker that reads `s` passes both;
/// one that has not opened it cannot check the first.
#[test]
fn two_compactors_list_one_stub_or_none_and_a_checker_passes_both() {
    let mut reads = Scene::new(Declares::S);
    reads.opens(reads.s);
    let mut waits = Scene::new(Declares::S);
    waits.replica.unread_bodies.insert(waits.s);
    let first = reads.listed();
    let second = waits.listed();
    assert_eq!(first, sorted(vec![reads.u, reads.v]));
    assert_eq!(second, sorted(vec![reads.f, reads.v]));
    let stubs = |ids: &[EventId]| ids.iter().map(|id| reads.stub(*id)).collect::<Vec<_>>();
    assert_eq!(reads.stub(reads.v), waits.stub(waits.v));
    assert_eq!(reads.check(stubs(&first)), Some(Checked::Passed));
    assert_eq!(reads.check(stubs(&second)), Some(Checked::Passed));
    assert_eq!(waits.check(stubs(&first)), Some(Checked::Waits));
    assert_eq!(waits.check(stubs(&second)), Some(Checked::Passed));
}

/// One reader lists the stubs of a compaction and checks a snapshot unit
/// reading each event once: a check of every stub after the listing makes
/// no reading the listing made.
#[test]
fn one_reader_reads_each_unit_once_across_a_listing_and_a_check() {
    let s = Scene::new(Declares::Nowhere);
    let reader = s.replica.checkpoint_reader();
    let log = s.log();
    let listed: Vec<EventId> =
        crate::compaction::standing_stubs(log, &s.cover(), &[s.v], &[], |event| {
            reader.hands_down_all(log, event) == Some(true)
        })
        .into_iter()
        .map(|stub| stub.id)
        .collect();
    assert_eq!(listed, sorted(vec![s.f, s.v]));
    let made = reader.readings_made();
    assert!(made > 0, "the listing reads what u hands down");
    for id in [s.f, s.u, s.v] {
        reader.hands_down(log, id).unwrap();
    }
    assert_eq!(reader.readings_made(), made, "nothing is read again");
}
