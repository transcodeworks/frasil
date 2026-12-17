//! Which spaces need a later version than this build (roster.md, "The
//! space descriptor", 2.8 The checkpoint record, step 3, and 3.16), kept
//! as the device judges them: each replica is looked at again wherever it
//! is judged (at load and at each settle) or dropped, and each change is
//! sent to the event holders, so that one is told whatever brought the
//! change: new events, a checkpoint's record object arriving after its
//! checkpoint, or a judgement made again.

use crate::device::State;
use crate::replica::Replica;
use frasil_events::EventId;
use std::collections::BTreeSet;
use tokio::sync::broadcast;

/// A change of whether a space needs a later version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LaterNews {
    /// The space.
    pub(crate) space: EventId,
    /// Whether it needs one now.
    pub(crate) needs: bool,
    /// The change's number: each change gets the next.
    pub(crate) generation: u64,
}

/// The spaces of the device that need a later version, with the number of
/// the last change, which every change sends.
#[derive(Debug)]
pub(crate) struct LaterVersions {
    spaces: BTreeSet<EventId>,
    generation: u64,
    news: broadcast::Sender<LaterNews>,
}

impl LaterVersions {
    pub(crate) fn new(news: broadcast::Sender<LaterNews>) -> Self {
        Self {
            spaces: BTreeSet::new(),
            generation: 0,
            news,
        }
    }

    /// Notes whether `space` needs a later version now, and sends the
    /// change if it is one.
    fn note(&mut self, space: EventId, needs: bool) {
        let changed = if needs {
            self.spaces.insert(space)
        } else {
            self.spaces.remove(&space)
        };
        if changed {
            self.generation += 1;
            let _ = self.news.send(LaterNews {
                space,
                needs,
                generation: self.generation,
            });
        }
    }

    /// Whether `space` needs a later version.
    pub(crate) fn needs(&self, space: &EventId) -> bool {
        self.spaces.contains(space)
    }

    /// The spaces that need a later version, and the number of the last
    /// change they reflect.
    pub(crate) fn now(&self) -> (BTreeSet<EventId>, u64) {
        (self.spaces.clone(), self.generation)
    }
}

impl State {
    /// Looks again at whether `space` needs a later version, as its
    /// replica is judged now, or not held.
    pub(crate) fn note_later_version(&mut self, space: &EventId) {
        let needs = self
            .replicas
            .get(space)
            .is_some_and(Replica::needs_later_version);
        self.later.note(*space, needs);
    }
}
