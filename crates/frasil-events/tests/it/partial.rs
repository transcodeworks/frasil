//! A partial replica's placement by witnessed parents, `Path` checks and
//! proven order (units.md, "Partial replicas").

use frasil_crypto::schemes::{Scheme, Signer};
use frasil_events::envelope::{Envelope, EventId};
use frasil_events::kind;
use frasil_events::{Cuts, Event, EventClass, Log, Placement, Stub, check_path, decode};

fn signer(n: u8) -> Signer {
    Signer::from_seeds(&[n; 32], &[n.wrapping_add(50); 32], None)
}

fn genesis(founder: &Signer, body: &[u8]) -> Event {
    let envelope = Envelope {
        kind: kind::SPACE,
        log: None,
        ed: *founder.identity_key(),
        kc: *founder.kc(),
        seq: 1,
        prev: None,
        parents: vec![],
        cuts: Vec::new(),
        body: body.to_vec(),
        scheme: Scheme::Hybrid,
    };
    decode(&envelope.sign(founder)).unwrap()
}

fn event(
    signer: &Signer,
    kind: u8,
    log: EventId,
    seq: u64,
    prev: Option<EventId>,
    parents: &[EventId],
) -> Event {
    let scheme = if kind == kind::UNIT {
        Scheme::Ed25519
    } else {
        Scheme::Hybrid
    };
    let mut parents = parents.to_vec();
    parents.extend(prev);
    parents.sort();
    parents.dedup();
    let envelope = Envelope {
        kind,
        log: Some(log),
        ed: *signer.identity_key(),
        kc: *signer.kc(),
        seq,
        prev,
        parents,
        cuts: Vec::new(),
        body: format!("event {seq}").into_bytes(),
        scheme,
    };
    decode(&envelope.sign(signer)).unwrap()
}

/// A space whose founder F removes after a chain of B's units in a stream
/// the partial replica does not hold:
///
/// ```text
/// g <- u1 (A, held) <- w1 (B) <- w2 (B) <- r (F, space event)
/// ```
struct History {
    g: Event,
    u1: Event,
    w1: Event,
    w2: Event,
    r: Event,
    a: Signer,
}

fn history() -> History {
    let (f, a, b) = (signer(1), signer(2), signer(3));
    let g = genesis(&f, b"genesis");
    let log = g.id();
    let u1 = event(&a, kind::UNIT, log, 1, None, &[g.id()]);
    let w1 = event(&b, kind::UNIT, log, 1, None, &[u1.id()]);
    let w2 = event(&b, kind::UNIT, log, 2, Some(w1.id()), &[]);
    let r = event(&f, kind::SPACE, log, 2, Some(g.id()), &[w2.id()]);
    History {
        g,
        u1,
        w1,
        w2,
        r,
        a,
    }
}

#[test]
fn an_event_is_placed_once_each_parent_is_placed_stubbed_or_witnessed() {
    let h = history();
    let mut log = Log::new(h.g.clone()).unwrap();
    log.place(h.u1.clone()).unwrap();
    assert_eq!(
        log.place(h.r.clone()).unwrap(),
        Placement::Pending(vec![h.w2.id()])
    );
    // The replica fetches w2 and checks it; it does not fetch w2's parents.
    assert_eq!(log.witness(h.w2.clone()).unwrap(), vec![h.r.id()]);
    assert!(log.contains(h.r.id()));
    assert!(!log.contains(h.w2.id()));
    assert_eq!(log.witnessed(h.w2.id()).map(Event::id), Some(h.w2.id()));
    assert_eq!(log.wanted(), Vec::<EventId>::new());
    // A witness is in no view and no chain, and is never a head.
    assert!(!log.canonical().contains(&h.w2.id()));
    assert!(log.chain(h.w2.author()).is_empty());
    assert!(!log.heads().contains(&h.w2.id()));
    // The heights resting on a witness are lower bounds.
    assert!(log.is_height_exact(h.u1.id()));
    assert!(!log.is_height_exact(h.r.id()));
    assert!(!log.is_height_exact(h.w2.id()));
    assert_eq!(log.height(h.w2.id()), Some(1));
    assert_eq!(log.height(h.r.id()), Some(2));
    // Witnessing again, or witnessing a placed event, changes nothing.
    assert_eq!(log.witness(h.w2.clone()).unwrap(), Vec::<EventId>::new());
    assert_eq!(log.witness(h.u1.clone()).unwrap(), Vec::<EventId>::new());
    assert_eq!(log.witnessed(h.u1.id()), None);
}

#[test]
fn proven_order_follows_witnesses_and_paths() {
    let h = history();
    let mut log = Log::new(h.g.clone()).unwrap();
    log.place(h.u1.clone()).unwrap();
    log.witness(h.w2.clone()).unwrap();
    log.place(h.r.clone()).unwrap();
    // r is placed through w2, whose parent w1 the replica does not hold:
    // u1 is not proven before r, nor r before u1.
    assert!(log.proves_before(h.g.id(), h.r.id()));
    assert!(log.proves_before(h.w2.id(), h.r.id()));
    assert!(!log.proves_before(h.u1.id(), h.r.id()));
    assert!(!log.proves_before(h.r.id(), h.u1.id()));
    assert!(!log.proves_before(h.r.id(), h.r.id()));
    // A path that does not check changes nothing.
    let wrong = vec![h.w1.clone(), h.w2.clone()];
    assert_eq!(log.add_path(h.r.id(), h.u1.id(), wrong).unwrap(), None);
    assert_eq!(log.add_path(h.r.id(), h.u1.id(), Vec::new()).unwrap(), None);
    // From an event the replica does not hold, nothing checks.
    let path = vec![h.w1.clone()];
    assert_eq!(log.add_path(h.r.id(), h.g.id(), path).unwrap(), None);
    assert!(log.witnessed(h.w1.id()).is_none());
    ancestry_agrees(&log, &[h.w1.id(), h.w2.id()]);
    // A `Path` from r down to u1 checks: its events are witnessed, and u1
    // is proven before r.
    let path = vec![h.w2.clone(), h.w1.clone()];
    assert_eq!(
        log.add_path(h.r.id(), h.u1.id(), path).unwrap(),
        Some(Vec::new())
    );
    assert!(log.witnessed(h.w1.id()).is_some());
    assert!(log.proves_before(h.u1.id(), h.r.id()));
    assert!(log.proves_before(h.g.id(), h.w1.id()));
    // The log's order is proven order.
    assert!(log.precedes(h.u1.id(), h.r.id()));
    assert!(log.precedes(h.g.id(), h.r.id()));
    assert!(!log.precedes(h.r.id(), h.u1.id()));
    ancestry_agrees(&log, &[h.w1.id(), h.w2.id()]);
}

#[test]
fn witnesses_and_paths_of_another_log_are_refused() {
    let h = history();
    let mut log = Log::new(h.g.clone()).unwrap();
    let other = genesis(&signer(9), b"another space");
    let stray = event(&signer(9), kind::UNIT, other.id(), 1, None, &[other.id()]);
    assert_eq!(log.witness(stray.clone()), Err(EventClass::WrongLog));
    // A path naming another log's event, which links up, is refused.
    let from = event(&signer(9), kind::UNIT, h.g.id(), 1, None, &[stray.id()]);
    log.witness(from.clone()).unwrap();
    assert_eq!(
        log.add_path(from.id(), other.id(), vec![stray]),
        Err(EventClass::WrongLog)
    );
}

#[test]
fn a_partial_replica_cites_units_whose_parents_are_witnessed() {
    let h = history();
    let mut log = Log::new(h.g.clone()).unwrap();
    log.place(h.u1.clone()).unwrap();
    log.witness(h.w2.clone()).unwrap();
    // A's next unit in a held stream builds on B's witnessed unit.
    let v = event(&h.a, kind::UNIT, h.g.id(), 2, Some(h.u1.id()), &[h.w2.id()]);
    assert_eq!(
        log.place(v.clone()).unwrap(),
        Placement::Placed(vec![v.id()])
    );
    let citable = log.citable(|_| true);
    assert!(citable.contains(&v.id()));
    assert!(!citable.contains(&h.w2.id()));
    assert_eq!(log.heads_in(&citable), vec![v.id()]);
    assert!(log.is_closed(&citable));
}

#[test]
fn a_witnessed_event_placed_later_leaves_the_witnesses() {
    let h = history();
    let mut log = Log::new(h.g.clone()).unwrap();
    log.place(h.u1.clone()).unwrap();
    log.witness(h.w1.clone()).unwrap();
    // The replica opens B's stream: w1 is placed, and stops being a witness.
    assert_eq!(
        log.place(h.w1.clone()).unwrap(),
        Placement::Placed(vec![h.w1.id()])
    );
    assert!(log.witnessed(h.w1.id()).is_none());
    assert_eq!(log.witnesses().count(), 0);
    assert!(log.contains(h.w1.id()));
    assert!(log.is_height_exact(h.w1.id()));
}

#[test]
fn without_witnesses_proven_order_is_causal_order() {
    let h = history();
    let mut log = Log::new(h.g.clone()).unwrap();
    for e in [&h.u1, &h.w1, &h.w2, &h.r] {
        log.place(e.clone()).unwrap();
    }
    let ids = log.canonical();
    for &a in &ids {
        assert!(log.is_height_exact(a));
        for &b in &ids {
            assert_eq!(log.proves_before(a, b), log.precedes(a, b), "{a:?} {b:?}");
        }
    }
}

#[test]
fn a_path_checks_link_by_link() {
    let h = history();
    let path = [h.w2.clone(), h.w1.clone()];
    assert!(check_path(&path, &h.r, h.u1.id()));
    assert!(check_path(&path[..1], &h.r, h.w1.id()));
    assert!(!check_path(&path, &h.r, h.g.id()));
    assert!(!check_path(&[], &h.r, h.w2.id()));
    assert!(!check_path(std::slice::from_ref(&h.w1), &h.r, h.u1.id()));
    assert!(!check_path(&[h.w1.clone(), h.w2.clone()], &h.r, h.u1.id()));
}

/// units.md, "Partial replicas", "Heights": a height resting on a witness
/// whose parents the replica does not all hold is a lower bound, and it
/// learns the height by fetching those parents by ID.
#[test]
fn a_partial_replica_learns_a_height_by_fetching_the_witnesses_parents() {
    let h = history();
    let mut log = Log::new(h.g.clone()).unwrap();
    log.place(h.u1.clone()).unwrap();
    log.witness(h.w2.clone()).unwrap();
    log.place(h.r.clone()).unwrap();
    // g 0, u1 1, w1 2, w2 3, r 4 at a full replica.
    assert_eq!(log.height(h.r.id()), Some(2));
    assert!(!log.is_height_exact(h.r.id()));
    assert_eq!(log.heights_wanted([h.r.id()]), vec![h.w1.id()]);
    assert_eq!(log.heights_wanted([h.u1.id()]), Vec::<EventId>::new());
    // w1's parent u1 is placed: every height is known now, and revised.
    log.witness(h.w1.clone()).unwrap();
    assert!(log.is_height_exact(h.w1.id()));
    assert!(log.is_height_exact(h.w2.id()));
    assert!(log.is_height_exact(h.r.id()));
    assert_eq!(log.height(h.w1.id()), Some(2));
    assert_eq!(log.height(h.w2.id()), Some(3));
    assert_eq!(log.height(h.r.id()), Some(4));
    assert_eq!(log.heights_wanted([h.r.id()]), Vec::<EventId>::new());
    assert_eq!(log.canonical(), vec![h.g.id(), h.u1.id(), h.r.id()]);
}

/// A `Path` witnesses its events child first; the heights resting on them
/// are revised as each parent arrives, so they never fall below a held
/// parent's, and canonical order extends proven order.
#[test]
fn heights_rise_as_witnessed_parents_arrive() {
    let h = history();
    let mut log = Log::new(h.g.clone()).unwrap();
    log.place(h.u1.clone()).unwrap();
    log.witness(h.w2.clone()).unwrap();
    log.place(h.r.clone()).unwrap();
    let path = vec![h.w2.clone(), h.w1.clone()];
    log.add_path(h.r.id(), h.u1.id(), path).unwrap().unwrap();
    let held = [h.g.id(), h.u1.id(), h.w1.id(), h.w2.id(), h.r.id()];
    for &a in &held {
        for &b in &held {
            if log.precedes(a, b) {
                assert!(log.height(a) < log.height(b), "{a:?} {b:?}");
            }
        }
    }
    assert_eq!(log.proven_past(h.r.id()).len(), 4);
    // A full replica's log gives the same heights.
    let mut full = Log::new(h.g.clone()).unwrap();
    for e in [&h.u1, &h.w1, &h.w2, &h.r] {
        full.place(e.clone()).unwrap();
    }
    for &id in &held {
        assert_eq!(log.height(id), full.height(id), "{id:?}");
        assert!(log.is_height_exact(id));
    }
}

/// A stub stands for a parent with a signed height: a witness on it knows
/// its height.
#[test]
fn a_stub_gives_a_witness_its_height() {
    let h = history();
    let mut log = Log::new(h.g.clone()).unwrap();
    log.place(h.u1.clone()).unwrap();
    log.witness(h.w2.clone()).unwrap();
    log.place(h.r.clone()).unwrap();
    log.add_stub(frasil_events::Stub {
        id: h.w1.id(),
        author: *h.w1.author(),
        seq: h.w1.seq(),
        height: 2,
        kind: h.w1.kind(),
        cuts: frasil_events::Cuts::NONE,
    });
    assert!(log.is_height_exact(h.r.id()));
    assert_eq!(log.height(h.r.id()), Some(4));
}

/// Taking a stub back, as when a base is discarded, puts back to pending
/// only what rests on it: an event placed on a witness stays placed, and
/// the heights that rested on the stub are no longer known.
#[test]
fn a_stub_taken_back_leaves_what_rests_on_witnesses_placed() {
    let h = history();
    let log_id = h.g.id();
    let mut log = Log::new(h.g.clone()).unwrap();
    log.place(h.u1.clone()).unwrap();
    log.witness(h.w2.clone()).unwrap();
    log.place(h.r.clone()).unwrap();
    log.add_stub(frasil_events::Stub {
        id: h.w1.id(),
        author: *h.w1.author(),
        seq: h.w1.seq(),
        height: 2,
        kind: h.w1.kind(),
        cuts: frasil_events::Cuts::NONE,
    });
    // A unit placed on the stub alone, and one placed on it in turn.
    let on_stub = event(&signer(4), kind::UNIT, log_id, 1, None, &[h.w1.id()]);
    let above = event(&signer(4), kind::UNIT, log_id, 2, Some(on_stub.id()), &[]);
    log.place(on_stub.clone()).unwrap();
    log.place(above.clone()).unwrap();
    assert!(log.is_height_exact(h.r.id()));

    let mut gone = log.retract_stubs([h.w1.id(), EventId([0x77; 32])]);
    gone.sort();
    let mut expected = vec![on_stub.id(), above.id()];
    expected.sort();
    assert_eq!(gone, expected);
    assert!(log.stub(h.w1.id()).is_none());
    assert!(log.is_pending(on_stub.id()) && log.is_pending(above.id()));
    assert!(
        log.contains(h.r.id()),
        "what rests on a witness stays placed"
    );
    assert!(!log.is_height_exact(h.w2.id()));
    assert!(!log.is_height_exact(h.r.id()));
    assert!(log.wanted().contains(&h.w1.id()));

    // The event itself arrives: everything is placed, at known heights.
    log.witness(h.w1.clone()).unwrap();
    assert!(log.contains(on_stub.id()) && log.contains(above.id()));
    assert!(log.is_height_exact(h.r.id()));
    assert_eq!(log.height(h.r.id()), Some(4));
}

/// A number below `n`, from a small generator the seed drives.
fn draw(state: &mut u64, n: usize) -> usize {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    usize::try_from(*state >> 33).unwrap() % n
}

/// Random histories of four authors, each held in part: of each event the
/// replica places it, holds a stub of it, witnesses it, knows it dropped or
/// holds nothing, and they come in any order. A log with no witness, which
/// tells order by heights, and one with witnesses answer alike however
/// order is asked for. Then each dropped parent comes as a stub, after the
/// events placed on it, and [`Log::pasts_of`] still answers as
/// [`Log::precedes`] does.
#[test]
fn every_way_of_asking_for_order_agrees_on_random_histories() {
    let signers: Vec<Signer> = (1..5).map(signer).collect();
    let mut stubbed = 0;
    for seed in 1..=60u64 {
        let state = &mut (seed * 0x9e37_79b9);
        let g = genesis(&signers[0], b"genesis");
        let mut whole = Log::new(g.clone()).unwrap();
        let mut all = vec![g.clone()];
        let mut tips = [None; 4];
        for _ in 0..40 {
            let author = draw(state, 4);
            let (seq, prev) = tips[author].map_or((1, None), |(seq, id)| (seq + 1, Some(id)));
            let parents: Vec<EventId> = (0..=draw(state, 3))
                .map(|_| all[draw(state, all.len())].id())
                .collect();
            let made = event(&signers[author], kind::UNIT, g.id(), seq, prev, &parents);
            tips[author] = Some((seq, made.id()));
            whole.place(made.clone()).unwrap();
            all.push(made);
        }
        let mut log = Log::new(g.clone()).unwrap();
        let mut rest = all[1..].to_vec();
        while !rest.is_empty() {
            let made = rest.swap_remove(draw(state, rest.len()));
            match draw(state, 12) {
                0 => {
                    log.add_stub(stub_of(&whole, &made));
                }
                1 if seed % 2 == 0 => {
                    log.witness(made).unwrap();
                }
                2 => {
                    log.drop_parent(made.id());
                }
                3 => {}
                _ => {
                    log.place(made).unwrap();
                }
            }
        }
        let ids: Vec<EventId> = all.iter().map(Event::id).collect();
        ancestry_agrees(&log, &ids);
        ancestry_agrees(&whole, &[]);
        // Stubs of the dropped parents, after the events placed on them.
        let mut late = 0;
        for made in &all {
            if log.dropped_ids().any(|id| id == made.id()) {
                log.add_stub(stub_of(&whole, made));
                late += 1;
            }
        }
        pasts_agree(&log, &ids);
        stubbed += late;
    }
    assert!(stubbed > 20, "{stubbed} stubs after their events");
}

/// Random histories held in part, changed in rounds: an event is placed,
/// held as a stub, witnessed, dropped with its height or without, taken
/// out of the log and kept as dropped, or replaced by a stub, in any order
/// and after the events placed on it, and at the end some placed events
/// are taken out and known by stubs. In each state [`Log::pasts_of`]
/// answers as [`Log::precedes`] does, and [`Log::ancestry`] as both about
/// every placed event.
#[test]
fn every_way_of_asking_for_order_agrees_as_what_is_held_changes() {
    let signers: Vec<Signer> = (1..5).map(signer).collect();
    let mut late = 0;
    for seed in 1..=40u64 {
        let state = &mut (seed * 0x9e37_79b9);
        let g = genesis(&signers[0], b"genesis");
        let mut whole = Log::new(g.clone()).unwrap();
        let mut all = vec![g.clone()];
        let mut tips = [None; 4];
        for _ in 0..36 {
            let author = draw(state, 4);
            let (seq, prev) = tips[author].map_or((1, None), |(seq, id)| (seq + 1, Some(id)));
            let recent = all.len().min(8);
            let parents: Vec<EventId> = (0..=draw(state, 3))
                .map(|_| all[all.len() - 1 - draw(state, recent)].id())
                .collect();
            let made = event(&signers[author], kind::UNIT, g.id(), seq, prev, &parents);
            tips[author] = Some((seq, made.id()));
            whole.place(made.clone()).unwrap();
            all.push(made);
        }
        let ids: Vec<EventId> = all.iter().map(Event::id).collect();
        let mut log = Log::new(g.clone()).unwrap();
        for round in 0..5 {
            let mut rest = all[1..].to_vec();
            while !rest.is_empty() {
                let made = rest.swap_remove(draw(state, rest.len()));
                let (id, height) = (made.id(), whole.height(made.id()).unwrap());
                match draw(state, if round == 0 { 14 } else { 40 }) {
                    0 => {
                        late += u32::from(log.is_dropped(id));
                        log.add_stub(stub_of(&whole, &made));
                    }
                    1 if seed % 3 == 0 => {
                        log.witness(made).unwrap();
                    }
                    2 => {
                        log.drop_parent(id);
                    }
                    3 => {
                        log.drop_parent_at(id, height);
                    }
                    4 => {
                        log.drop_placed(id, None);
                    }
                    5 => {
                        log.drop_placed(id, Some(height));
                    }
                    6 => {
                        log.stand_in(stub_of(&whole, &made));
                    }
                    8.. if round == 0 || draw(state, 3) == 0 => {
                        log.place(made).unwrap();
                    }
                    _ => {}
                }
            }
            pasts_agree(&log, &ids);
        }
        // Placed events taken out, each then known by a stub after the
        // events placed on it.
        for _ in 0..6 {
            let made = &all[1 + draw(state, all.len() - 1)];
            if log.drop_placed(made.id(), None) {
                log.add_stub(stub_of(&whole, made));
                late += 1;
            }
        }
        pasts_agree(&log, &ids);
    }
    assert!(late > 100, "{late} stubs after their events");
}

/// A stub of `made`, at the height a full replica gives it.
fn stub_of(whole: &Log, made: &Event) -> Stub {
    Stub {
        id: made.id(),
        author: *made.author(),
        seq: made.seq(),
        height: whole.height(made.id()).unwrap(),
        kind: made.kind(),
        cuts: Cuts::NONE,
    }
}

/// A parent dropped, then known by a stub after an event was placed on it:
/// the event keeps the height it had, below the stub's. [`Log::precedes`],
/// which walks by heights, finds the stub before none of what is at or
/// below its height, and [`Log::pasts_of`] answers alike; [`Log::ancestry`]
/// follows the parent link.
#[test]
fn a_parent_stubbed_after_the_events_on_it_is_before_as_precedes_finds() {
    let (s1, s2, s3, s4) = (signer(1), signer(2), signer(3), signer(4));
    let g = genesis(&s1, b"genesis");
    let a = event(&s1, kind::UNIT, g.id(), 1, None, &[g.id()]);
    let p = event(&s2, kind::UNIT, g.id(), 1, None, &[a.id()]);
    let c = event(&s3, kind::UNIT, g.id(), 1, None, &[p.id(), g.id()]);
    let d = event(&s3, kind::UNIT, g.id(), 2, Some(c.id()), &[]);
    let q = event(&s1, kind::UNIT, g.id(), 2, Some(a.id()), &[]);
    let r = event(&s4, kind::UNIT, g.id(), 1, None, &[q.id(), d.id()]);
    let mut whole = Log::new(g.clone()).unwrap();
    for made in [&a, &p, &c, &d, &q, &r] {
        whole.place(made.clone()).unwrap();
    }
    let mut log = Log::new(g.clone()).unwrap();
    log.place(a.clone()).unwrap();
    log.drop_parent(p.id());
    for made in [&c, &d, &q, &r] {
        log.place(made.clone()).unwrap();
    }
    log.add_stub(stub_of(&whole, &p));
    assert_eq!(log.height(p.id()), Some(2));
    assert_eq!(log.height(c.id()), Some(1), "it keeps its height");
    let ids = [g.id(), a.id(), p.id(), c.id(), d.id(), q.id(), r.id()];
    let pasts = log.pasts_of(ids);
    let at = |later: &Event| {
        let before = pasts.before(later.id());
        ids.iter()
            .zip(before)
            .map(|(id, before)| {
                assert_eq!(
                    before,
                    log.precedes(*id, later.id()),
                    "{id:?} before {later:?}"
                );
                (*id, before)
            })
            .collect::<std::collections::BTreeMap<_, _>>()
    };
    // The stub is above the event on it, and above what rests on that.
    for later in [&c, &d, &r] {
        assert!(!at(later)[&p.id()], "{later:?}");
        assert!(log.ancestry(later.id()).includes(p.id()), "{later:?}");
    }
    assert!(at(&r)[&c.id()] && at(&r)[&q.id()] && at(&r)[&a.id()]);
    pasts_agree(&log, &ids);
}

/// [`Log::pasts_of`] answers each pair among `ids` as [`Log::precedes`]
/// does, and [`Log::ancestry`] holds all [`Log::precedes`] finds.
fn pasts_agree(log: &Log, extra: &[EventId]) {
    let mut ids = log.canonical();
    ids.extend_from_slice(extra);
    let pasts = log.pasts_of(ids.iter().copied());
    for &later in &ids {
        let ancestry = log.ancestry(later);
        let before = pasts.before(later);
        for (&earlier, before) in ids.iter().zip(before) {
            let precedes = log.precedes(earlier, later);
            assert_eq!(before, precedes, "{earlier:?} before {later:?}");
            assert!(
                !precedes || ancestry.includes(earlier),
                "{earlier:?} before {later:?}"
            );
            if log.event(earlier).is_some() {
                assert_eq!(ancestry.includes(earlier), precedes, "{earlier:?} placed");
            }
        }
    }
}

/// [`Log::ancestry`] and [`Log::pasts_of`] answer each pair among `ids` as
/// [`Log::precedes`] does.
fn ancestry_agrees(log: &Log, extra: &[EventId]) {
    let mut ids = log.canonical();
    ids.extend_from_slice(extra);
    let pasts = log.pasts_of(ids.iter().copied());
    for &later in &ids {
        let ancestry = log.ancestry(later);
        let before = pasts.before(later);
        for (&earlier, before) in ids.iter().zip(before) {
            let precedes = log.precedes(earlier, later);
            assert_eq!(
                ancestry.includes(earlier),
                precedes,
                "{earlier:?} before {later:?}"
            );
            assert_eq!(before, precedes, "{earlier:?} before {later:?}");
        }
    }
}
