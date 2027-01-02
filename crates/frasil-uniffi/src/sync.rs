//! Where a space stands with the sources the device syncs it with: its
//! status, the waits for it to be caught up, a feed of the status, and the
//! device's reports of each change of a space's state.

use crate::{Device, Result, Space, Subscription, follow, run};
use std::sync::Arc;

/// Where a space stands with the sources the device syncs it with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SyncState {
    /// No source has been connected for the space since the device opened.
    NotYet,
    /// A source is connected, and either none has listed what it holds
    /// yet, or the device lacks something one listed.
    CatchingUp,
    /// The device holds everything a connected source listed when its
    /// sync began, and no connected source listed anything it lacks.
    CaughtUp,
    /// No source is connected now, though one was since the device opened.
    Away,
}

impl From<frasil::SyncState> for SyncState {
    fn from(state: frasil::SyncState) -> Self {
        match state {
            frasil::SyncState::CatchingUp => Self::CatchingUp,
            frasil::SyncState::CaughtUp => Self::CaughtUp,
            frasil::SyncState::Away => Self::Away,
            _ => Self::NotYet,
        }
    }
}

/// A source a space syncs with.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum SyncSource {
    /// An always-on peer, by its URL as given to `Device::connect`.
    Peer {
        /// The peer's URL.
        url: String,
    },
    /// A member's device, over a member connection.
    Member {
        /// Its member ID.
        id: String,
    },
}

impl SyncSource {
    /// The source `source` names, if this build knows its kind.
    fn of(source: &frasil::SyncSource) -> Option<Self> {
        Some(match source {
            frasil::SyncSource::Peer(url) => Self::Peer { url: url.clone() },
            frasil::SyncSource::Member(id) => Self::Member { id: id.to_string() },
            _ => return None,
        })
    }
}

/// Where a space stands with one source.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SyncSourceStatus {
    /// The source.
    pub source: SyncSource,
    /// Whether it has listed what it holds on its current connection.
    pub listed: bool,
    /// Whether this device holds everything it listed.
    pub caught_up: bool,
}

/// Where a space stands with the sources the device syncs it with, and
/// what it has still to send.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SyncStatus {
    /// Where it stands.
    pub state: SyncState,
    /// Every source connected for the space now, and where the space
    /// stands with each.
    pub sources: Vec<SyncSourceStatus>,
    /// While `CaughtUp`, when the device last became so since it opened;
    /// once it is no longer, when it stopped being so: seconds since
    /// 1970-01-01T00:00:00Z by the device's clock. None when it has not
    /// been caught up in the space since it opened.
    pub caught_up_at: Option<u64>,
    /// The sources it was caught up with then, or is now.
    pub caught_up_with: Vec<SyncSource>,
    /// This device's changes in the space not yet durable: what it has
    /// still to send. It is no part of `state`.
    pub pending_changes: u64,
    /// Whether the space's sync with always-on peers is paused.
    pub paused: bool,
}

impl From<frasil::SyncStatus> for SyncStatus {
    fn from(status: frasil::SyncStatus) -> Self {
        Self {
            state: status.state.into(),
            sources: status
                .sources
                .iter()
                .filter_map(|source| {
                    Some(SyncSourceStatus {
                        source: SyncSource::of(&source.source)?,
                        listed: source.listed,
                        caught_up: source.caught_up,
                    })
                })
                .collect(),
            caught_up_at: status.caught_up_at,
            caught_up_with: status
                .caught_up_with
                .iter()
                .filter_map(SyncSource::of)
                .collect(),
            pending_changes: status.pending_changes,
            paused: status.paused,
        }
    }
}

/// Hears where a space stands with its sources.
#[uniffi::export(with_foreign)]
pub trait SyncListener: Send + Sync {
    /// The status, then each time it differs.
    fn status(&self, status: SyncStatus);
    /// The read failed.
    fn failed(&self, message: String);
}

/// A change of where a space stands, as the device reports it: only when
/// the state changes, and nothing once `Device::shutdown` was called.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SyncReport {
    /// The space's ID.
    pub space: String,
    /// Where it stands now.
    pub state: SyncState,
}

impl SyncReport {
    /// The report of a device event, if it is a change of a space's state.
    fn of(event: frasil::Event) -> Option<Self> {
        let frasil::Event::SyncChanged { space, state } = event else {
            return None;
        };
        Some(Self {
            space: space.to_string(),
            state: state.into(),
        })
    }
}

/// Hears each change of where the device's spaces stand.
#[uniffi::export(with_foreign)]
pub trait SyncReportListener: Send + Sync {
    /// A space's state changed.
    fn reported(&self, report: SyncReport);
}

#[uniffi::export(async_runtime = "tokio")]
impl Space {
    /// Where the space stands with the sources this device syncs it with:
    /// `CaughtUp` once the device holds everything a connected source
    /// listed when its sync began. It says nothing of the source itself,
    /// and covers events, not file bytes, nor an index.
    pub async fn sync_status(&self) -> SyncStatus {
        let space = self.inner.clone();
        run(async move { space.sync_status().await }).await.into()
    }

    /// Whether the space is caught up now.
    pub async fn is_caught_up(&self) -> bool {
        let space = self.inner.clone();
        run(async move { space.is_caught_up().await }).await
    }

    /// Waits at most `within_ms` milliseconds until the space is caught
    /// up, and returns its status; at once when it already is. Fails with
    /// `Timeout` when it is not by then, and at once when the device shuts
    /// down.
    pub async fn wait_caught_up(&self, within_ms: u64) -> Result<SyncStatus> {
        let space = self.inner.clone();
        let within = std::time::Duration::from_millis(within_ms);
        Ok(run(async move { space.wait_caught_up(within).await })
            .await?
            .into())
    }

    /// As `wait_caught_up`, until the device is caught up with an
    /// always-on peer.
    pub async fn wait_caught_up_with_peer(&self, within_ms: u64) -> Result<SyncStatus> {
        let space = self.inner.clone();
        let within = std::time::Duration::from_millis(within_ms);
        Ok(
            run(async move { space.wait_caught_up_with_peer(within).await })
                .await?
                .into(),
        )
    }

    /// Follows where the space stands: the current status, then each
    /// change.
    pub fn observe_sync(&self, listener: Arc<dyn SyncListener>) -> Arc<Subscription> {
        let observed = self.inner.observe_sync();
        let failing = listener.clone();
        Subscription::spawn(
            &self.runtime,
            follow(
                observed,
                move |status: frasil::SyncStatus| listener.status(status.into()),
                move |message| failing.failed(message),
            ),
        )
    }
}

#[uniffi::export]
impl Device {
    /// Follows each change of where the device's spaces stand, from now
    /// on.
    pub fn sync_reports(&self, listener: Arc<dyn SyncReportListener>) -> Arc<Subscription> {
        let mut events = self.inner.events();
        Subscription::spawn(&self.runtime, async move {
            while let Some(event) = events.next().await {
                if let Some(report) = SyncReport::of(event) {
                    listener.reported(report);
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{SyncReport, SyncState};

    /// A change of a space's state crosses as its report, with the space's
    /// ID; no other event does.
    #[test]
    fn a_change_of_state_crosses_as_its_report() {
        let space = frasil::SpaceId::from_bytes([7; 32]);
        for (state, crossed) in [
            (frasil::SyncState::CatchingUp, SyncState::CatchingUp),
            (frasil::SyncState::CaughtUp, SyncState::CaughtUp),
            (frasil::SyncState::Away, SyncState::Away),
            (frasil::SyncState::NotYet, SyncState::NotYet),
        ] {
            assert_eq!(
                SyncReport::of(frasil::Event::SyncChanged { space, state }),
                Some(SyncReport {
                    space: space.to_string(),
                    state: crossed
                })
            );
        }
        assert_eq!(SyncReport::of(frasil::Event::BadDerivation), None);
    }
}
