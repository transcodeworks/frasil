//! What a stub gives the events that name it as a parent (events.md, 3.11
//! Cuts; units.md, 2.10 Stubs). A replica that holds a unit only as a stub
//! reads it to hand down the cuts the stub carries. A snapshot unit's stub
//! carries every cut its unit declares and stands only for a unit that hands
//! them all down, so a replica that holds it reads the events on it as one
//! that holds the unit. A reader that counts every space event but a
//! genesis as a checkpoint reads no event to hand down less than one that
//! knows the checkpoints.

use frasil_crypto::schemes::{Scheme, Signer};
use frasil_events::cuts::{self, Cuts, CutsCheck};
use frasil_events::envelope::{Envelope, EventId};
use frasil_events::kind;
use frasil_events::{Event, Log, Stub, decode};
use std::collections::BTreeSet;

fn signer(n: u8) -> Signer {
    Signer::from_seeds(&[n; 32], &[n.wrapping_add(70); 32], None)
}

fn event(
    signer: &Signer,
    kind: u8,
    log: Option<EventId>,
    seq: u64,
    prev: Option<EventId>,
    parents: &[EventId],
    cuts: &[EventId],
) -> Event {
    let scheme = if kind == kind::UNIT {
        Scheme::Ed25519
    } else {
        Scheme::Hybrid
    };
    let mut parents = parents.to_vec();
    parents.extend(prev);
    parents.sort_unstable();
    let mut cuts = cuts.to_vec();
    cuts.sort_unstable();
    let envelope = Envelope {
        kind,
        log,
        ed: *signer.identity_key(),
        kc: *signer.kc(),
        seq,
        prev,
        parents,
        cuts,
        body: format!("event {seq}").into_bytes(),
        scheme,
    };
    decode(&envelope.sign(signer)).unwrap()
}

/// ```text
/// g <- c (checkpoint) <- s (space event, no checkpoint)
/// g <- x (checkpoint, beside c)
///
/// A: a1 [c] <- a2 [c] <- a3 [c]          valid, an honest writer alone
/// B: b1 [c] on a1                         valid
/// W: w1 [c, x] on c                       void: no parent gives x
///    w2 [c] on w1 and c                   valid
/// V: w2r [c, x] on w1 and c               void: repeats x
/// H: h [c] on w2 and c                    valid
/// K: k1 [s] on s                          void: s is no checkpoint
/// U: u0 [c] <- u1 [c, x] <- u2 [c, x] <- u3 [c] (with c)   valid, void, void, valid
/// J: j [c] on u3 and c                    valid
/// ```
struct Scene {
    g: Event,
    c: Event,
    x: Event,
    s: Event,
    a1: Event,
    a2: Event,
    a3: Event,
    b1: Event,
    w1: Event,
    w2: Event,
    w2r: Event,
    h: Event,
    k1: Event,
    u0: Event,
    u1: Event,
    u2: Event,
    u3: Event,
    j: Event,
}

fn scene() -> Scene {
    let f = signer(1);
    let g = event(&f, kind::SPACE, None, 1, None, &[], &[]);
    let log = Some(g.id());
    let c = event(&f, kind::SPACE, log, 2, Some(g.id()), &[], &[]);
    let x = event(&signer(7), kind::SPACE, log, 1, None, &[g.id()], &[]);
    let s = event(&f, kind::SPACE, log, 3, Some(c.id()), &[], &[c.id()]);
    let (a, b, w, v, hh, k, u, jj) = (
        signer(2),
        signer(3),
        signer(4),
        signer(6),
        signer(5),
        signer(8),
        signer(9),
        signer(10),
    );
    let a1 = event(&a, kind::UNIT, log, 1, None, &[c.id()], &[c.id()]);
    let a2 = event(&a, kind::UNIT, log, 2, Some(a1.id()), &[], &[c.id()]);
    let a3 = event(&a, kind::UNIT, log, 3, Some(a2.id()), &[], &[c.id()]);
    let b1 = event(&b, kind::UNIT, log, 1, None, &[a1.id()], &[c.id()]);
    let w1 = event(&w, kind::UNIT, log, 1, None, &[c.id()], &[c.id(), x.id()]);
    let w2 = event(&w, kind::UNIT, log, 2, Some(w1.id()), &[c.id()], &[c.id()]);
    let w2r = event(
        &v,
        kind::UNIT,
        log,
        1,
        None,
        &[w1.id(), c.id()],
        &[c.id(), x.id()],
    );
    let h = event(&hh, kind::UNIT, log, 1, None, &[w2.id(), c.id()], &[c.id()]);
    let k1 = event(&k, kind::UNIT, log, 1, None, &[s.id()], &[s.id()]);
    let u0 = event(&u, kind::UNIT, log, 1, None, &[c.id()], &[c.id()]);
    let u1 = event(
        &u,
        kind::UNIT,
        log,
        2,
        Some(u0.id()),
        &[],
        &[c.id(), x.id()],
    );
    let u2 = event(
        &u,
        kind::UNIT,
        log,
        3,
        Some(u1.id()),
        &[],
        &[c.id(), x.id()],
    );
    let u3 = event(&u, kind::UNIT, log, 4, Some(u2.id()), &[c.id()], &[c.id()]);
    let j = event(&jj, kind::UNIT, log, 1, None, &[u3.id(), c.id()], &[c.id()]);
    Scene {
        g,
        c,
        x,
        s,
        a1,
        a2,
        a3,
        b1,
        w1,
        w2,
        w2r,
        h,
        k1,
        u0,
        u1,
        u2,
        u3,
        j,
    }
}

fn full(s: &Scene) -> Log {
    let mut log = Log::new(s.g.clone()).unwrap();
    for e in [
        &s.c, &s.x, &s.s, &s.a1, &s.a2, &s.a3, &s.b1, &s.w1, &s.w2, &s.w2r, &s.h, &s.k1, &s.u0,
        &s.u1, &s.u2, &s.u3, &s.j,
    ] {
        log.place(e.clone()).unwrap();
    }
    log
}

fn stub(full: &Log, e: &Event, cuts: &[EventId]) -> Stub {
    Stub {
        id: e.id(),
        author: *e.author(),
        seq: e.seq(),
        height: full.height(e.id()).unwrap(),
        kind: kind::UNIT,
        cuts: Cuts::new(cuts).unwrap_or_default(),
    }
}

/// A log that never held the events `stubs` stand for.
fn without(s: &Scene, stubs: &[Stub], then: &[&Event]) -> Log {
    let mut log = Log::new(s.g.clone()).unwrap();
    for e in [&s.c, &s.x, &s.s] {
        log.place(e.clone()).unwrap();
    }
    for stub in stubs {
        log.add_stub(*stub);
    }
    for e in then {
        log.place((*e).clone()).unwrap();
    }
    log
}

fn name(c: &CutsCheck) -> &'static str {
    match c {
        CutsCheck::Correct => "Correct",
        CutsCheck::Bad => "Bad",
        CutsCheck::Pending(_) => "Pending",
    }
}

/// A stub of a unit that hands down every cut it declares, carrying them,
/// gives the events on it what the unit gives them; a stub that carries
/// none gives none.
#[test]
fn a_stub_gives_the_cuts_it_carries() {
    let s = scene();
    let known: BTreeSet<EventId> = [s.c.id(), s.x.id()].into();
    let full = full(&s);
    let row = |log: &Log| -> Vec<&'static str> {
        [&s.a2, &s.a3, &s.b1]
            .iter()
            .map(|e| name(&log.check_cuts(&known, e)))
            .collect()
    };
    let held = row(&full);
    assert_eq!(held, ["Correct", "Correct", "Correct"]);
    let declared = without(
        &s,
        &[stub(&full, &s.a1, s.a1.cuts())],
        &[&s.a2, &s.a3, &s.b1],
    );
    assert_eq!(row(&declared), held);
    let none = without(&s, &[stub(&full, &s.a1, &[])], &[&s.a2, &s.a3, &s.b1]);
    assert_eq!(row(&none), ["Bad", "Bad", "Bad"]);
}

/// A replica that holds a unit that hands down nothing only as a stub
/// carrying every cut it declares reads the events naming it as a parent
/// from that stub, and no event after them otherwise than a replica that
/// holds the unit. A compactor writes no such stub.
#[test]
fn a_stub_of_a_unit_that_hands_down_nothing_reaches_only_the_events_on_it() {
    let s = scene();
    let known: BTreeSet<EventId> = [s.c.id(), s.x.id()].into();
    let full = full(&s);
    assert_eq!(name(&full.check_cuts(&known, &s.w1)), "Bad");
    assert_eq!(cuts::hands_down(&full, &known, s.w1.id()), Ok(Vec::new()));
    let row = |log: &Log| -> Vec<&'static str> {
        [&s.w2, &s.w2r, &s.h]
            .iter()
            .map(|e| name(&log.check_cuts(&known, e)))
            .collect()
    };
    let held = row(&full);
    assert_eq!(held, ["Correct", "Bad", "Correct"]);
    let declared = without(
        &s,
        &[stub(&full, &s.w1, s.w1.cuts())],
        &[&s.w2, &s.w2r, &s.h],
    );
    assert_eq!(row(&declared), ["Bad", "Correct", "Correct"]);
}

/// A reader that counts every space event but a genesis as a checkpoint
/// reads no event to hand down fewer cuts than one that knows the
/// checkpoints; it reads more only for an event that declares a space
/// event that is no checkpoint.
#[test]
fn counting_every_space_event_as_a_checkpoint_reads_no_less_handed_down() {
    let s = scene();
    let known: BTreeSet<EventId> = [s.c.id(), s.x.id()].into();
    let every = |_: &Event| Some(true);
    for e in [
        &s.a1, &s.a2, &s.b1, &s.w1, &s.w2, &s.w2r, &s.h, &s.u1, &s.u2, &s.u3, &s.k1,
    ] {
        // Each reading on a log of its own: a log keeps what it read an
        // event to hand down, whichever reader asked.
        let exact = cuts::hands_down(&full(&s), &known, e.id()).unwrap();
        let every_one = cuts::hands_down(&full(&s), &every, e.id()).unwrap();
        assert!(every_one.len() >= exact.len());
        assert_eq!(every_one.len() != exact.len(), e.id() == s.k1.id());
    }
    assert_eq!(
        cuts::hands_down(&full(&s), &every, s.k1.id()).unwrap(),
        s.k1.cuts()
    );
}

/// A replica that never held the past, holding a chain of units that hand
/// down nothing in full on a stub of their parent, reads every event as a
/// replica that holds all of it. Without the first unit of that chain the
/// next one waits for it.
#[test]
fn units_that_hand_down_nothing_held_on_a_stub_of_their_parent_read_alike() {
    let s = scene();
    let known: BTreeSet<EventId> = [s.c.id(), s.x.id()].into();
    let full = full(&s);
    let read = |log: &Log| -> Vec<(&'static str, usize)> {
        [&s.u1, &s.u2, &s.u3, &s.j]
            .iter()
            .map(|e| {
                (
                    name(&log.check_cuts(&known, e)),
                    cuts::hands_down(log, &known, e.id()).map_or(usize::MAX, |c| c.len()),
                )
            })
            .collect()
    };
    let held = read(&full);
    assert_eq!(
        held,
        [("Bad", 0), ("Bad", 0), ("Correct", 1), ("Correct", 1)]
    );
    let on_a_stub = without(
        &s,
        &[stub(&full, &s.u0, s.u0.cuts())],
        &[&s.u1, &s.u2, &s.u3, &s.j],
    );
    assert_eq!(read(&on_a_stub), held);
    let mut log = Log::new(s.g.clone()).unwrap();
    for e in [&s.c, &s.x] {
        log.place(e.clone()).unwrap();
    }
    assert!(matches!(
        log.place(s.u2.clone()),
        Ok(frasil_events::Placement::Pending(_))
    ));
}
