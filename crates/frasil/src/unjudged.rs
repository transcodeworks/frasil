//! How long the space events a replica cannot judge yet hold its device
//! back from handing out keys (roster.md, 3.18 Handing out keys while an
//! event waits, "The bound").
//!
//! Each author that administered has an allowance of [`UNJUDGED_BOUND`]
//! seconds. The space has two: one of [`UNJUDGED_SPACE_BOUND`] seconds for
//! the authors that administer in the replica's view, and one of
//! [`UNJUDGED_FORMER_BOUND`] seconds for those that administered and no
//! longer do. An event runs down its author's allowance and the space's
//! allowance of its author's kind, and nothing of the other, so that a
//! removed administrator spends nothing of what waits for an
//! administrator's removal.
//!
//! The clock reads whole seconds, and time is counted in them. An
//! allowance is charged a second for every second of the clock in which
//! one of its events counts, from the second the event starts counting,
//! and once for that second however many count: a wait that begins and
//! ends within one second costs that second. Every second of the clock in
//! which none of its events counts gives back a tenth of a second, one
//! second for every [`UNJUDGED_RETURN`], up to the full amount.
//!
//! An event counts while it waits, unless it is waited out: an event is
//! waited out when its author's allowance or the space's runs out while it
//! counts, or when it arrives while either is spent, and it never counts
//! again. An event waited out holds nothing back and stops nothing coming
//! back.

use std::collections::{BTreeMap, BTreeSet};

use frasil_crypto::device::DeviceId;
use frasil_events::EventId;

/// How long, in seconds, the space events of one author that a replica
/// cannot judge yet hold its device back at most, from a full allowance
/// (roster.md, 3.18 Handing out keys while an event waits).
pub const UNJUDGED_BOUND: u64 = 60;

/// How long, in seconds, the space events of all authors that administer
/// in a replica's view, which it cannot judge yet, hold its device back at
/// most, from a full allowance.
pub const UNJUDGED_SPACE_BOUND: u64 = 180;

/// How long, in seconds, the space events of all authors that no longer
/// administer in a replica's view, which it cannot judge yet, hold its
/// device back at most, from a full allowance: apart from
/// [`UNJUDGED_SPACE_BOUND`], so that they spend nothing of what waits for
/// an administrator's event.
pub const UNJUDGED_FORMER_BOUND: u64 = 60;

/// How many seconds must pass, with nothing counting, for one second of an
/// allowance to come back.
pub const UNJUDGED_RETURN: u64 = 10;

/// Allowances are counted in tenths of a second, so that a second that
/// passes gives back a tenth.
const TENTHS: u64 = 10;
const AUTHOR_FULL: u64 = UNJUDGED_BOUND * TENTHS;
/// The two allowances of a space, in full: for the authors that administer
/// in the view, and for those that no longer do.
const FULL: [u64; 2] = [
    UNJUDGED_SPACE_BOUND * TENTHS,
    UNJUDGED_FORMER_BOUND * TENTHS,
];

/// One allowance: what is left, and the last second of the clock it was
/// charged for.
#[derive(Clone, Copy, Debug)]
struct Allowance {
    /// What is left, in tenths of a second.
    left: u64,
    /// The last second of the clock it was charged for: charged once,
    /// however many of its events count in it.
    paid: Option<u64>,
}

impl Allowance {
    fn full(full: u64) -> Self {
        Self {
            left: full,
            paid: None,
        }
    }

    /// Whether an event may start counting on it in the second `now`: that
    /// second is charged already, or a whole second is left to charge it.
    fn open(&self, now: u64) -> bool {
        self.paid == Some(now) || self.left >= TENTHS
    }

    /// Charges the second `now`, once.
    fn charge(&mut self, now: u64) {
        if self.paid != Some(now) {
            self.left -= TENTHS;
            self.paid = Some(now);
        }
    }

    /// Brings it from the second `at` of the last note up to `now`, a later
    /// one: its events that counted after that note go on counting the
    /// `counted` seconds after `at`, each charged; the other seconds that
    /// have ended since `at`, those from `at` to `now - 1`, give back a
    /// tenth each. The second `now` has not ended: it is charged if
    /// counting reaches it, and otherwise settled later.
    fn close(&mut self, at: u64, now: u64, counted: u64, full: u64) {
        let span = now - at;
        let first = u64::from(self.paid == Some(at));
        self.left -= counted * TENTHS;
        if counted > 0 {
            self.paid = Some(at + counted);
        }
        let charged = first + counted.min(span - 1);
        self.left = give_back(self.left, span - charged, full);
    }
}

/// One author's allowance, and its events that count now.
#[derive(Clone, Debug)]
struct Author {
    allowance: Allowance,
    /// Its events that wait and are not waited out, as the last note left
    /// them.
    counting: BTreeSet<EventId>,
    /// Whether, at the last note, it no longer administered in the view:
    /// which of the space's two allowances its events run down.
    former: bool,
}

impl Default for Author {
    fn default() -> Self {
        Self {
            allowance: Allowance::full(AUTHOR_FULL),
            counting: BTreeSet::new(),
            former: false,
        }
    }
}

/// The allowances of one replica, as of its last note
/// ([`Allowances::note`]), on the device's monotonic clock. Kept in memory:
/// a device starts with every allowance full.
#[derive(Clone, Debug)]
pub(crate) struct Allowances {
    /// The second of the clock of the last note.
    at: Option<u64>,
    /// The space's two allowances: for authors that administer in the
    /// view, and for those that no longer do.
    space: [Allowance; 2],
    /// By author, those not full or with events that count.
    authors: BTreeMap<DeviceId, Author>,
    /// The events waited out that still wait.
    outwaited: BTreeSet<EventId>,
}

impl Default for Allowances {
    fn default() -> Self {
        Self {
            at: None,
            space: [Allowance::full(FULL[0]), Allowance::full(FULL[1])],
            authors: BTreeMap::new(),
            outwaited: BTreeSet::new(),
        }
    }
}

fn give_back(left: u64, passed: u64, full: u64) -> u64 {
    left.saturating_add(passed.saturating_mul(TENTHS) / UNJUDGED_RETURN)
        .min(full)
}

/// Whole seconds of an allowance.
fn seconds(tenths: u64) -> u64 {
    tenths / TENTHS
}

impl Allowances {
    /// Brings the allowances up to `now`, from what counted at the last
    /// note: the events that counted go on counting, each second charged
    /// to their author's allowance and once to the space's of their
    /// author's kind, as long as a whole second of both is left; then
    /// they are waited out. The seconds that ended with nothing counting
    /// give back a tenth each.
    fn advance(&mut self, now: u64) {
        let Some(at) = self.at else {
            self.at = Some(now);
            return;
        };
        if now <= at {
            return;
        }
        self.at = Some(now);
        let span = now - at;
        let space = self.space;
        // The seconds after `at` that each author's events went on
        // counting, and each of the space's allowances.
        let mut held = [0; 2];
        for author in self.authors.values_mut() {
            let mut counted = 0;
            if !author.counting.is_empty() {
                let pool = usize::from(author.former);
                counted = span.min(seconds(author.allowance.left.min(space[pool].left)));
                held[pool] = held[pool].max(counted);
                if counted < span {
                    self.outwaited.append(&mut author.counting);
                }
            }
            author.allowance.close(at, now, counted, AUTHOR_FULL);
        }
        for (pool, allowance) in self.space.iter_mut().enumerate() {
            allowance.close(at, now, held[pool], FULL[pool]);
        }
    }

    /// Notes, at `now`, the events that wait by author: the space events
    /// of other authors that administered that the replica cannot judge
    /// yet. `None` while the replica cannot tell which events those are, as
    /// while a partial replica's roster waits for heights: none counts
    /// then, and those waited out stay so. `administer` are the devices
    /// that administer in the replica's view now: the events of any other
    /// author run down the allowance of those that no longer do.
    pub(crate) fn note(
        &mut self,
        now: u64,
        waiting: Option<BTreeMap<DeviceId, Vec<EventId>>>,
        administer: &BTreeSet<DeviceId>,
    ) {
        self.advance(now);
        let now = self.at.unwrap_or(now);
        for author in self.authors.values_mut() {
            author.counting.clear();
        }
        if let Some(waiting) = waiting {
            let still: BTreeSet<EventId> = waiting.values().flatten().copied().collect();
            self.outwaited.retain(|id| still.contains(id));
            for (by, ids) in waiting {
                let ids: BTreeSet<EventId> = ids
                    .into_iter()
                    .filter(|id| !self.outwaited.contains(id))
                    .collect();
                if ids.is_empty() {
                    continue;
                }
                let former = !administer.contains(&by);
                let pool = &mut self.space[usize::from(former)];
                let author = self.authors.entry(by).or_default();
                author.former = former;
                if author.allowance.open(now) && pool.open(now) {
                    // It counts from this second, charged at once.
                    author.allowance.charge(now);
                    pool.charge(now);
                    author.counting = ids;
                } else {
                    // Arrived with an allowance spent: waited out at once.
                    self.outwaited.extend(ids);
                }
            }
        }
        self.authors
            .retain(|_, author| author.allowance.left < AUTHOR_FULL || !author.counting.is_empty());
    }

    /// Whether, at `now`, an event that counts holds the device back: the
    /// second of the last note is charged for it, and each later one is
    /// while a whole second of its allowances is left for it.
    pub(crate) fn holds(&self, now: u64) -> bool {
        let Some(at) = self.at else {
            return false;
        };
        let span = now.saturating_sub(at);
        self.authors
            .values()
            .filter(|author| !author.counting.is_empty())
            .any(|author| {
                let pool = self.space[usize::from(author.former)];
                span <= seconds(author.allowance.left.min(pool.left))
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn author(n: u8) -> DeviceId {
        DeviceId([n; 32])
    }

    fn event(n: u32) -> EventId {
        let mut id = [0; 32];
        id[..4].copy_from_slice(&n.to_le_bytes());
        EventId(id)
    }

    /// The events that wait, each never judged.
    struct Run {
        allowances: Allowances,
        waiting: BTreeMap<DeviceId, Vec<EventId>>,
        /// The authors that administer now.
        administer: BTreeSet<DeviceId>,
        now: u64,
        held: u64,
    }

    impl Run {
        fn new() -> Self {
            let mut allowances = Allowances::default();
            let administer: BTreeSet<DeviceId> = (0..=20).map(author).collect();
            allowances.note(0, Some(BTreeMap::new()), &administer);
            Self {
                allowances,
                administer,
                waiting: BTreeMap::new(),
                now: 0,
                held: 0,
            }
        }

        /// An event arrives; past five that wait, the oldest of its
        /// author's are dropped, as the pending limits would.
        fn arrive(&mut self, by: DeviceId, id: EventId) {
            let ids = self.waiting.entry(by).or_default();
            ids.push(id);
            if ids.len() > 5 {
                ids.remove(0);
            }
            self.allowances
                .note(self.now, Some(self.waiting.clone()), &self.administer);
        }

        fn judge_all(&mut self) {
            self.waiting.clear();
            self.allowances
                .note(self.now, Some(BTreeMap::new()), &self.administer);
        }

        /// Moves on one second at a time, counting the seconds held.
        fn pass(&mut self, seconds: u64) {
            for _ in 0..seconds {
                if self.allowances.holds(self.now) {
                    self.held += 1;
                }
                self.now += 1;
            }
        }

        /// The most that any set of authors can hold the device back in
        /// `length` seconds, `full` the allowance at the start: held `h`
        /// and free `length - h`, `h <= full + (length - h) / 10`.
        fn bound(full: u64, length: u64) -> u64 {
            (full * UNJUDGED_RETURN + length) / (UNJUDGED_RETURN + 1)
        }
    }

    #[test]
    fn one_author_holds_a_minute_then_a_tenth_of_the_time_it_waits() {
        let mut run = Run::new();
        run.arrive(author(1), event(1));
        run.pass(60);
        assert_eq!(run.held, 60);
        assert!(!run.allowances.holds(run.now));
        // A new event of the same author with nothing given back yet is
        // waited out at once; time passes and gives back a second in ten.
        run.arrive(author(1), event(2));
        assert!(!run.allowances.holds(run.now));
        run.pass(100);
        assert_eq!(run.held, 60);
        run.arrive(author(1), event(3));
        run.pass(100);
        assert_eq!(run.held, 70, "ten seconds came back in the hundred");
    }

    #[test]
    fn many_authors_hold_three_minutes_then_a_share_of_one_in_eleven() {
        // A new author with a fresh event every second, never judged: the
        // most anyone can send.
        let length = 22_000;
        let mut run = Run::new();
        for second in 0..length {
            run.arrive(author((second % 20) as u8), event(second as u32));
            run.pass(1);
        }
        let bound = Run::bound(UNJUDGED_SPACE_BOUND, length);
        println!("held {} s of {length}, bound {bound}", run.held);
        assert!(run.held <= bound, "{} of {bound}", run.held);
        assert!(run.held + 20 >= bound, "{} of {bound}", run.held);
    }

    #[test]
    fn one_author_alone_is_held_to_one_in_eleven() {
        let length = 22_000;
        let mut run = Run::new();
        for second in 0..length {
            run.arrive(author(1), event(second as u32));
            run.pass(1);
        }
        let bound = Run::bound(UNJUDGED_BOUND, length);
        println!("held {} s of {length}, bound {bound}", run.held);
        assert!(run.held <= bound, "{} of {bound}", run.held);
        assert!(run.held + 20 >= bound, "{} of {bound}", run.held);
    }

    #[test]
    fn short_waits_spend_nothing_that_does_not_come_back() {
        let mut run = Run::new();
        for n in 0..1_000 {
            run.arrive(author(1), event(n));
            run.pass(1);
            run.judge_all();
            run.pass(300);
        }
        run.arrive(author(1), event(5_000));
        assert!(run.allowances.holds(run.now));
        run.pass(60);
        assert!(!run.allowances.holds(run.now));
    }

    #[test]
    fn an_event_waited_out_stops_nothing_coming_back_and_holds_no_more() {
        let mut run = Run::new();
        run.arrive(author(1), event(1));
        run.pass(60);
        // Event 1 waits on, waited out: the allowance comes back in full
        // over ten minutes all the same.
        run.pass(600);
        assert_eq!(run.held, 60);
        run.allowances
            .note(run.now, Some(run.waiting.clone()), &run.administer);
        assert!(!run.allowances.holds(run.now));
        run.arrive(author(1), event(2));
        run.pass(60);
        assert_eq!(run.held, 120);
    }

    #[test]
    fn the_space_runs_out_before_the_authors() {
        let mut run = Run::new();
        for n in 0..3 {
            run.arrive(author(n), event(u32::from(n)));
            run.pass(60);
        }
        assert_eq!(run.held, 180);
        // A fourth author, with its own minute full, waits on the space.
        run.arrive(author(9), event(9));
        assert!(!run.allowances.holds(run.now));
        run.pass(50);
        run.arrive(author(10), event(10));
        run.pass(10);
        assert_eq!(run.held, 185, "the five seconds the fifty gave back");
    }

    #[test]
    fn while_the_roster_waits_for_heights_the_events_waited_out_stay_so() {
        let mut run = Run::new();
        run.arrive(author(1), event(1));
        run.pass(60);
        run.allowances.note(run.now, None, &run.administer);
        run.pass(10);
        run.allowances
            .note(run.now, Some(run.waiting.clone()), &run.administer);
        assert!(!run.allowances.holds(run.now));
    }

    #[test]
    fn a_wait_cut_short_by_heights_resumes_with_what_was_left() {
        let mut run = Run::new();
        run.arrive(author(1), event(1));
        run.pass(20);
        run.allowances.note(run.now, None, &run.administer);
        assert!(!run.allowances.holds(run.now));
        run.pass(100);
        run.allowances
            .note(run.now, Some(run.waiting.clone()), &run.administer);
        run.pass(60);
        // The second the wait was cut short in counted too: thirty-nine
        // left, nine and nine tenths came back, and the second it resumes
        // in is charged.
        assert_eq!(run.held, 20 + 48);
    }

    /// Authors 100 and up administered and no longer do.
    fn former(n: u8) -> DeviceId {
        author(100 + n)
    }

    #[test]
    fn former_administrators_spend_nothing_of_what_waits_for_an_administrator() {
        let mut run = Run::new();
        // Three of them spend all they have together, a minute, and one
        // keeps it spent with a new event every second.
        for n in 0..3 {
            run.arrive(former(n), event(u32::from(n)));
            run.pass(60);
        }
        assert_eq!(run.held, 66, "a minute, and what came back of it");
        for second in 0..600 {
            run.arrive(former(0), event(1_000 + second));
            run.pass(1);
        }
        assert!(run.held <= Run::bound(UNJUDGED_FORMER_BOUND, 780));
        assert!(
            run.held >= 110,
            "about a second in eleven of the ten minutes"
        );
        // An administrator's event is waited for the whole minute all the
        // same, with the stream going on.
        run.held = 0;
        run.arrive(author(1), event(5_000));
        assert!(run.allowances.holds(run.now));
        for second in 0..60 {
            assert!(run.allowances.holds(run.now), "second {second}");
            run.arrive(former(0), event(6_000 + second));
            run.pass(1);
        }
        assert!(!run.allowances.holds(run.now));
    }

    #[test]
    fn administrators_and_former_ones_together_hold_two_seconds_in_eleven() {
        let length = 22_000;
        let bound =
            Run::bound(UNJUDGED_SPACE_BOUND, length) + Run::bound(UNJUDGED_FORMER_BOUND, length);
        // Both kinds send a fresh event every second.
        let mut run = Run::new();
        for second in 0..length {
            run.arrive(author((second % 4) as u8), event(second as u32));
            run.arrive(former((second % 4) as u8), event((length + second) as u32));
            run.pass(1);
        }
        println!(
            "both every second: held {} s of {length}, bound {bound}",
            run.held
        );
        assert!(run.held <= bound, "{} of {bound}", run.held);
        // The worst: each second, a former administrator's event, and an
        // administrator's only when that one holds nothing back, so that
        // the two allowances are spent in different seconds, the smaller
        // first.
        let mut run = Run::new();
        for second in 0..length {
            run.arrive(former((second % 4) as u8), event(second as u32));
            if !run.allowances.holds(run.now) {
                run.arrive(author((second % 4) as u8), event((length + second) as u32));
            }
            run.pass(1);
        }
        println!("in turn: held {} s of {length}, bound {bound}", run.held);
        assert!(run.held <= bound, "{} of {bound}", run.held);
        // Close to it: while the first is spent the other is full, and
        // what would come back to it is lost.
        assert!(run.held + 25 >= bound, "{} of {bound}", run.held);
    }

    /// Real time in tenths of a second, on a clock that reads whole
    /// seconds, as the device's does.
    struct Fine {
        allowances: Allowances,
        waiting: BTreeMap<DeviceId, Vec<EventId>>,
        administer: BTreeSet<DeviceId>,
        tenth: u64,
        /// The tenths held, by second of the clock.
        held: Vec<u64>,
    }

    impl Fine {
        fn new(length: u64) -> Self {
            let mut allowances = Allowances::default();
            let administer: BTreeSet<DeviceId> = (0..=20).map(author).collect();
            allowances.note(0, Some(BTreeMap::new()), &administer);
            Self {
                allowances,
                waiting: BTreeMap::new(),
                administer,
                tenth: 0,
                held: vec![0; length as usize],
            }
        }

        fn clock(&self) -> u64 {
            self.tenth / 10
        }

        fn note(&mut self) {
            self.allowances
                .note(self.clock(), Some(self.waiting.clone()), &self.administer);
        }

        fn arrive(&mut self, by: DeviceId, id: EventId) {
            let ids = self.waiting.entry(by).or_default();
            ids.push(id);
            if ids.len() > 5 {
                ids.remove(0);
            }
            self.note();
        }

        fn judge(&mut self, id: EventId) {
            for ids in self.waiting.values_mut() {
                ids.retain(|other| *other != id);
            }
            self.waiting.retain(|_, ids| !ids.is_empty());
            self.note();
        }

        fn pass(&mut self, tenths: u64) {
            for _ in 0..tenths {
                let second = self.clock();
                if self.allowances.holds(second)
                    && let Some(held) = self.held.get_mut(second as usize)
                {
                    *held += 1;
                }
                self.tenth += 1;
            }
        }

        /// The seconds of the clock in which the device was held back at
        /// all, in the worst window of `length` of them.
        fn worst_window(&self, length: usize) -> u64 {
            let seconds: Vec<u64> = self
                .held
                .iter()
                .map(|tenths| u64::from(*tenths > 0))
                .collect();
            seconds
                .windows(length.min(seconds.len()))
                .map(|window| window.iter().sum())
                .max()
                .unwrap_or(0)
        }
    }

    #[test]
    fn a_wait_within_one_second_of_the_clock_costs_that_second() {
        // An event arrives at x.0 and is judged at x.9, every second: the
        // clock shows the same second for both.
        let length = 3_000;
        let mut fine = Fine::new(length);
        for second in 0..length {
            fine.arrive(author(1), event(second as u32));
            fine.pass(9);
            fine.judge(event(second as u32));
            fine.pass(1);
        }
        let tenths: u64 = fine.held.iter().sum();
        let seconds = fine.worst_window(length as usize);
        let bound = Run::bound(UNJUDGED_BOUND, length);
        println!(
            "held {}.{} s of {length} ({} seconds of the clock), bound {bound}",
            tenths / 10,
            tenths % 10,
            seconds,
        );
        assert!(seconds <= bound, "{seconds} of {bound}");
        assert!(tenths <= bound * 9, "{tenths} tenths of {bound} seconds");
    }

    #[test]
    fn no_pattern_of_arrivals_holds_more_than_two_seconds_in_eleven() {
        // A small random source, so that the runs are the same each time.
        let mut seed: u64 = 0x5eed;
        let mut draw = move |below: u64| {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (seed >> 33) % below
        };
        let length = 3_000;
        let mut worst = (0, 0, 0);
        for run in 0..40 {
            let mut fine = Fine::new(length);
            // Authors 0 to 3 administer, 100 to 103 no longer do; now and
            // then one of them changes kind.
            fine.administer = (0..4).map(author).collect();
            let arrivals = 2 + draw(30);
            let judgements = draw(30);
            let mut next = 0u32;
            while fine.clock() < length {
                let roll = draw(100);
                if roll < arrivals {
                    let n = draw(4) as u8;
                    let by = if draw(2) == 0 { author(n) } else { former(n) };
                    next += 1;
                    fine.arrive(by, event(next));
                } else if roll < arrivals + judgements {
                    let all: Vec<EventId> = fine.waiting.values().flatten().copied().collect();
                    if !all.is_empty() {
                        fine.judge(all[draw(all.len() as u64) as usize]);
                    }
                } else if roll == 99 {
                    let n = draw(4) as u8;
                    let (one, other) = (author(n), former(n));
                    for by in [one, other] {
                        if !fine.administer.remove(&by) {
                            fine.administer.insert(by);
                        }
                    }
                    fine.note();
                }
                fine.pass(1 + draw(4));
            }
            for window in [11, 60, 181, 241, 600, 1_000, 3_000] {
                let held = fine.worst_window(window);
                let bound = Run::bound(UNJUDGED_SPACE_BOUND, window as u64)
                    + Run::bound(UNJUDGED_FORMER_BOUND, window as u64);
                assert!(
                    held <= bound,
                    "run {run}: {held} of {window} s, bound {bound}"
                );
                if window == 3_000 && held > worst.0 {
                    worst = (held, bound, run);
                }
            }
        }
        println!(
            "worst: held {} of 3000 seconds of the clock, bound {} (run {})",
            worst.0, worst.1, worst.2
        );
    }
}
