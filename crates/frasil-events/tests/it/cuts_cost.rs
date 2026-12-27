//! What the cuts check costs on a log of a few thousand events, ignored by
//! default. Run it with
//!
//! ```text
//! cargo test --release -p frasil-events --test it cuts_cost:: -- --ignored --nocapture
//! ```
//!
//! Four authors write `EVENTS` units after a checkpoint, each citing its own
//! previous event and one or two recent ones, and a second checkpoint takes
//! the place of the first halfway. Measured: checking every event's cuts
//! twice, as two judgements of the whole log do; and the cuts a writer
//! declares on the log's heads, as each write asks them.
//!
//! A chain of units that each declare an ID no parent gives hands down
//! nothing at any of its links, which the log does not keep; one judgement
//! keeps every reading it makes in a [`Pass`], so it reads each unit once
//! however long the chain. That bound is checked by counting readings, not
//! measured.

use frasil_crypto::schemes::{Scheme, Signer};
use frasil_events::cuts::{self, Pass};
use frasil_events::envelope::{Envelope, EventId};
use frasil_events::{CutsCheck, Event, Log, decode, kind};
use std::collections::BTreeSet;
use std::time::Instant;

const EVENTS: usize = 4_000;
const WRITES: usize = 200;

fn signed(signer: &Signer, envelope: Envelope) -> Event {
    decode(&envelope.sign(signer)).unwrap()
}

#[test]
#[ignore = "a measurement"]
fn checking_every_event_of_a_large_log() {
    let signers: Vec<Signer> = (1..=4u8)
        .map(|i| Signer::from_seeds(&[i; 32], &[i + 100; 32], None))
        .collect();
    let genesis = signed(
        &signers[0],
        Envelope {
            kind: kind::SPACE,
            log: None,
            ed: *signers[0].identity_key(),
            kc: *signers[0].kc(),
            seq: 1,
            prev: None,
            parents: vec![],
            cuts: Vec::new(),
            body: b"genesis".to_vec(),
            scheme: Scheme::Hybrid,
        },
    );
    let g = genesis.id();
    let mut log = Log::new(genesis).unwrap();
    let mut chains: Vec<(u64, Option<EventId>)> =
        vec![(1, Some(g)), (0, None), (0, None), (0, None)];
    let mut checkpoints = BTreeSet::new();
    let mut all = vec![g];
    let mut events = Vec::new();
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = move |bound: u64| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state % bound
    };
    for step in 0..EVENTS {
        let author = usize::try_from(next(4)).unwrap();
        let mut parents = BTreeSet::new();
        parents.extend(chains[author].1);
        for _ in 0..=next(2) {
            let back = usize::try_from(next(4)).unwrap();
            parents.insert(all[all.len().saturating_sub(1 + back)]);
        }
        let parents: Vec<EventId> = parents.into_iter().collect();
        let is_checkpoint = step == 10 || step == EVENTS / 2;
        let cuts = log.cuts_for(&checkpoints, &parents).unwrap();
        chains[author].0 += 1;
        let event = signed(
            &signers[author],
            Envelope {
                kind: if is_checkpoint {
                    kind::SPACE
                } else {
                    kind::UNIT
                },
                log: Some(g),
                ed: *signers[author].identity_key(),
                kc: *signers[author].kc(),
                seq: chains[author].0,
                prev: chains[author].1,
                parents,
                cuts,
                body: (step as u64).to_be_bytes().to_vec(),
                scheme: if is_checkpoint {
                    Scheme::Hybrid
                } else {
                    Scheme::Ed25519
                },
            },
        );
        log.place(event.clone()).unwrap();
        if is_checkpoint {
            checkpoints.insert(event.id());
        }
        chains[author].1 = Some(event.id());
        all.push(event.id());
        events.push(event);
    }
    for pass in 1..=2 {
        let started = Instant::now();
        for event in &events {
            assert_eq!(log.check_cuts(&checkpoints, event), CutsCheck::Correct);
        }
        let elapsed = started.elapsed();
        eprintln!(
            "cuts check, pass {pass}: {:.1} ms for {} events, {:.2} µs each",
            elapsed.as_secs_f64() * 1000.0,
            events.len(),
            elapsed.as_secs_f64() * 1e6 / events.len() as f64
        );
    }
    let heads: Vec<EventId> = log.heads().into_iter().collect();
    let started = Instant::now();
    for _ in 0..WRITES {
        assert_eq!(log.cuts_for(&checkpoints, &heads).unwrap().len(), 1);
    }
    let elapsed = started.elapsed();
    eprintln!(
        "cuts a writer declares on {} heads: {:.2} µs each",
        heads.len(),
        elapsed.as_secs_f64() * 1e6 / WRITES as f64
    );
    // A log read back from rest, as a device opened again holds it.
    let cold = Log::decode_state(&log.encode_state()).unwrap();
    let started = Instant::now();
    assert_eq!(cold.cuts_for(&checkpoints, &heads).unwrap().len(), 1);
    eprintln!(
        "cuts a writer declares, first ask after reading the log back: {:.2} ms",
        started.elapsed().as_secs_f64() * 1000.0
    );
}

/// One writer's chain of `n` units after a checkpoint `c`, each citing the
/// one before it and declaring `c`, and with `void` an ID no parent gives
/// as well. Returns the log, its one checkpoint and the chain.
fn chain(n: usize, void: bool) -> (Log, BTreeSet<EventId>, Vec<Event>) {
    let founder = Signer::from_seeds(&[1; 32], &[101; 32], None);
    let writer = Signer::from_seeds(&[2; 32], &[102; 32], None);
    let genesis = signed(
        &founder,
        Envelope {
            kind: kind::SPACE,
            log: None,
            ed: *founder.identity_key(),
            kc: *founder.kc(),
            seq: 1,
            prev: None,
            parents: vec![],
            cuts: Vec::new(),
            body: b"genesis".to_vec(),
            scheme: Scheme::Hybrid,
        },
    );
    let g = genesis.id();
    let mut log = Log::new(genesis).unwrap();
    let c = signed(
        &founder,
        Envelope {
            kind: kind::SPACE,
            log: Some(g),
            ed: *founder.identity_key(),
            kc: *founder.kc(),
            seq: 2,
            prev: Some(g),
            parents: vec![g],
            cuts: Vec::new(),
            body: b"checkpoint".to_vec(),
            scheme: Scheme::Hybrid,
        },
    );
    let checkpoints: BTreeSet<EventId> = [c.id()].into();
    log.place(c.clone()).unwrap();
    let mut declared = vec![c.id()];
    if void {
        declared.push(EventId([0xee; 32]));
    }
    declared.sort_unstable();
    let mut prev: Option<EventId> = None;
    let mut events = Vec::with_capacity(n);
    for seq in 1..=n as u64 {
        let event = signed(
            &writer,
            Envelope {
                kind: kind::UNIT,
                log: Some(g),
                ed: *writer.identity_key(),
                kc: *writer.kc(),
                seq,
                prev,
                parents: vec![prev.unwrap_or(c.id())],
                cuts: declared.clone(),
                body: seq.to_be_bytes().to_vec(),
                scheme: Scheme::Ed25519,
            },
        );
        log.place(event.clone()).unwrap();
        prev = Some(event.id());
        events.push(event);
    }
    (log, checkpoints, events)
}

/// events.md, 3.11 Cuts: one judgement checks every unit of a chain of
/// 3,000 that hand down nothing, and of one as long that hand down all
/// they declare, with a number of readings of what an event hands down
/// linear in the chain's length: each event, the checkpoint included, is
/// read once.
#[test]
fn one_judgement_reads_each_event_of_a_chain_once() {
    const N: usize = 3_000;
    for void in [true, false] {
        let (log, checkpoints, events) = chain(N, void);
        let mut pass = Pass::new();
        let verdict = if void {
            CutsCheck::Bad
        } else {
            CutsCheck::Correct
        };
        for event in &events {
            assert_eq!(
                cuts::check_in(&mut pass, &log, &checkpoints, event),
                verdict
            );
        }
        let first = pass.readings_made();
        assert!(
            first <= N + 1,
            "void {void}: {first} readings for {N} units"
        );
        // A check reads the parents of what it checks: what the last unit
        // hands down is one reading more, made once.
        let last = events[N - 1].id();
        for _ in 0..2 {
            let handed = cuts::hands_down_in(&mut pass, &log, &checkpoints, last).unwrap();
            assert_eq!(handed.is_empty(), void);
            assert_eq!(pass.readings_made(), first + 1, "void {void}: read once");
        }
    }
}

/// A log that changes lets go of the readings a pass made over it.
#[test]
fn a_pass_reads_again_once_the_log_changes() {
    let (mut log, checkpoints, events) = chain(3, true);
    let mut pass = Pass::new();
    let last = events[2].clone();
    assert_eq!(
        cuts::check_in(&mut pass, &log, &checkpoints, &last),
        CutsCheck::Bad
    );
    let made = pass.readings_made();
    assert_eq!(
        cuts::check_in(&mut pass, &log, &checkpoints, &last),
        CutsCheck::Bad
    );
    assert_eq!(pass.readings_made(), made, "nothing read again");
    log.add_stub(frasil_events::Stub {
        id: EventId([0xdd; 32]),
        author: *last.author(),
        seq: 99,
        height: 99,
        kind: kind::UNIT,
        cuts: frasil_events::Cuts::NONE,
    });
    assert_eq!(
        cuts::check_in(&mut pass, &log, &checkpoints, &last),
        CutsCheck::Bad
    );
    assert!(
        pass.readings_made() > made,
        "read again over the changed log"
    );
}

/// The same chains, timed: one judgement of every unit through one pass,
/// and every unit checked on its own, as a caller without a pass checks
/// them.
#[test]
#[ignore = "a measurement"]
fn checking_a_chain_that_hands_down_nothing() {
    for void in [false, true] {
        for n in [500usize, 1_000, 2_000, 4_000] {
            let (log, checkpoints, events) = chain(n, void);
            let started = Instant::now();
            let mut pass = Pass::new();
            for event in &events {
                cuts::check_in(&mut pass, &log, &checkpoints, event);
            }
            let one = started.elapsed();
            let started = Instant::now();
            let mut made = 0;
            for event in &events {
                let mut alone = Pass::new();
                cuts::check_in(&mut alone, &log, &checkpoints, event);
                made += alone.readings_made();
            }
            let each = started.elapsed();
            eprintln!(
                "chain, void {void}, {n} units: one pass {:.1} ms, {} readings; \
                 a pass per unit {:.1} ms, {made} readings",
                one.as_secs_f64() * 1000.0,
                pass.readings_made(),
                each.as_secs_f64() * 1000.0,
            );
        }
    }
}
