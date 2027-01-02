//! Reads for applications that cache and show synced data: waiting for
//! what has not arrived, observed reads of each stream, a blob's status,
//! ranges of rows, and receipts for single writes.

#[cfg(any(feature = "adapter-records", feature = "adapter-blobs"))]
use super::observe::key;
use super::observe::not_arrived;
#[cfg(any(
    feature = "adapter-loro",
    feature = "adapter-records",
    feature = "adapter-blobs"
))]
use super::{Observed, StreamId, observe::Scope};
use super::{Space, UnitId};
use crate::error::{Error, Result};
use frasil_events::EventId;
use std::future::Future;
use std::time::Duration;
use tokio::sync::broadcast::error::RecvError;

impl Space {
    /// Runs `attempt` until it succeeds, or fails otherwise than with
    /// something not yet arrived ([`Error::UnknownStream`], `Missing`):
    /// again after each change of the space and each blob that arrives,
    /// for at most `within`.
    #[cfg_attr(
        not(any(
            feature = "adapter-loro",
            feature = "adapter-records",
            feature = "adapter-blobs"
        )),
        allow(dead_code)
    )]
    pub(crate) async fn when_available<T, Fut>(
        &self,
        within: Duration,
        attempt: impl Fn() -> Fut,
    ) -> Result<T>
    where
        Fut: Future<Output = Result<T>>,
    {
        let engine = self.device.engine();
        let space = self.id().event();
        // Subscribed before the first attempt, so that nothing that
        // arrives between the two is missed.
        let mut notices = engine.subscribe();
        let mut arrivals = engine.subscribe_arrivals();
        let mut deadline = self.device.sleep(within);
        loop {
            match attempt().await {
                Err(error) if not_arrived(&error) => {}
                done => return done,
            }
            loop {
                tokio::select! {
                    () = &mut deadline => return Err(Error::Timeout),
                    notice = notices.recv() => match notice {
                        Ok(notice) if notice.space == space && !notice.placed.is_empty() => break,
                        Ok(_) => {}
                        Err(RecvError::Lagged(_)) => break,
                        Err(RecvError::Closed) => return Err(Error::Timeout),
                    },
                    arrival = arrivals.recv() => match arrival {
                        Ok((from, _)) if from == space => break,
                        Ok(_) => {}
                        Err(RecvError::Lagged(_)) => break,
                        Err(RecvError::Closed) => return Err(Error::Timeout),
                    },
                }
            }
        }
    }
}

/// A receipt for one write: the change it made, and whether a peer keeps
/// it yet. From [`Records::write_with_receipt`](super::Records::write_with_receipt)
/// and the other `with_receipt` methods.
#[derive(Debug, Clone)]
pub struct Receipt {
    space: Space,
    unit: EventId,
}

impl Receipt {
    #[cfg_attr(
        not(any(
            feature = "adapter-loro",
            feature = "adapter-records",
            feature = "adapter-blobs"
        )),
        allow(dead_code)
    )]
    pub(crate) fn new(space: &Space, unit: EventId) -> Self {
        Self {
            space: space.clone(),
            unit,
        }
    }

    /// The change the write made.
    pub fn unit(&self) -> UnitId {
        UnitId::from_bytes(self.unit.0)
    }

    /// Whether a peer acknowledged the change, so that it no longer
    /// depends on this device (the same acknowledgement as
    /// [`Space::flush`]).
    pub async fn is_durable(&self) -> bool {
        !self
            .space
            .device
            .engine()
            .outbox(&self.space.id().event())
            .await
            .contains(&self.unit)
    }

    /// Waits until the change is durable, for at most `within`; the other
    /// changes of the space may still be pending. It wakes on each
    /// acknowledgement the device takes for the space.
    ///
    /// # Errors
    ///
    /// [`Error::Connection`] when no peer acknowledged it in time: it stays
    /// on this device, which sends it once it reaches a peer.
    pub async fn durable(&self, within: Duration) -> Result<()> {
        let engine = self.space.device.engine();
        let space = self.space.id().event();
        // Subscribed before the first look, so that no acknowledgement
        // between the two is missed.
        let mut notices = engine.subscribe();
        let mut deadline = self.space.device.sleep(within);
        loop {
            if self.is_durable().await {
                return Ok(());
            }
            loop {
                tokio::select! {
                    () = &mut deadline => {
                        return Err(Error::Connection(
                            "no peer holds this change yet; it stays on this device".into(),
                        ));
                    }
                    notice = notices.recv() => match notice {
                        Ok(notice) if notice.space == space => break,
                        Ok(_) => {}
                        Err(RecvError::Lagged(_)) => break,
                        Err(RecvError::Closed) => {
                            return Err(Error::Connection("the device is closed".into()));
                        }
                    },
                }
            }
        }
    }
}

#[cfg(feature = "adapter-loro")]
mod document {
    use super::{Duration, Observed, Receipt, Result, Scope, Space, StreamId};
    use crate::client::Document;
    use frasil_store::store::{MaybeSend, MaybeSync};

    impl Space {
        /// A Loro document of the space, once this device holds it: at
        /// once if it does, else as soon as a change of it arrives, for at
        /// most `within`.
        ///
        /// # Errors
        ///
        /// [`crate::Error::Timeout`] when it has not arrived in time;
        /// [`crate::Error::Invalid`] for a stream of another kind.
        pub async fn document_when_available(
            &self,
            id: StreamId,
            within: Duration,
        ) -> Result<Document> {
            self.when_available(within, || self.document(id)).await
        }
    }

    impl Document {
        /// Observes a read of the document: `read` runs on a copy of it
        /// now, then again after each change of it, and the [`Observed`]
        /// tells its observers each time the result differs.
        pub fn observe<T, F>(&self, read: F) -> Observed<T>
        where
            T: PartialEq + MaybeSend + MaybeSync + 'static,
            F: Fn(&loro::LoroDoc) -> T + MaybeSend + MaybeSync + 'static,
        {
            let read = std::sync::Arc::new(read);
            let document = self.clone();
            self.space.device.observed(
                None,
                &self.space,
                Scope::stream(&self.space, self.opening.stream()),
                move |_| {
                    let (document, read) = (document.clone(), read.clone());
                    async move { Ok(read(&document.read().await?)) }
                },
            )
        }

        /// Edits the document as [`Document::edit`] does, and returns a
        /// [`Receipt`] for the change. For an edit written as several
        /// changes, the receipt is for the last of them, whose past holds
        /// the others: it is durable once all of them are.
        ///
        /// # Errors
        ///
        /// As [`Document::edit`].
        pub async fn edit_with_receipt<E: core::fmt::Display>(
            &self,
            edit: impl FnOnce(&loro::LoroDoc) -> core::result::Result<(), E>,
        ) -> Result<Receipt> {
            let unit = self
                .space
                .device
                .engine()
                .try_edit_document(self.space.id().event(), &self.opening, edit)
                .await?;
            Ok(Receipt::new(&self.space, unit))
        }
    }
}

#[cfg(feature = "adapter-records")]
mod records {
    use super::{Duration, Observed, Receipt, Result, Scope, Space, StreamId, key};
    use crate::client::streams::records_state;
    use crate::client::{Records, Row, Transaction};
    use frasil_adapter_records::changeset::MARKER;
    use frasil_base::cbor::Value;
    use std::collections::BTreeMap;
    use std::ops::Bound;

    /// A row's visible columns, when its marker shows it
    /// (adapter-records.md, section 2.1).
    fn visible(cells: &BTreeMap<String, frasil_adapter_records::state::Cell>) -> Option<Row> {
        let shows = cells
            .get(MARKER)
            .is_some_and(|marker| marker.value == Some(Value::Unsigned(1)));
        shows.then(|| {
            cells
                .iter()
                .filter(|(column, _)| column.as_str() != MARKER)
                .filter_map(|(column, cell)| Some((column.clone(), cell.value.clone()?)))
                .collect()
        })
    }

    impl Space {
        /// Records tables of the space, once this device holds them: at
        /// once if it does, else as soon as a change of them arrives, for
        /// at most `within`.
        ///
        /// # Errors
        ///
        /// [`crate::Error::Timeout`] when they have not arrived in time;
        /// [`crate::Error::Invalid`] for a stream of another kind.
        pub async fn records_when_available(
            &self,
            id: StreamId,
            within: Duration,
        ) -> Result<Records> {
            self.when_available(within, || self.records(id)).await
        }
    }

    impl Records {
        /// The visible rows of a table, in key order, from the first key
        /// after `after` (from the first key for `None`), at most `limit`
        /// of them. Pass the last key read as `after` for the next page.
        ///
        /// # Errors
        ///
        /// [`crate::Error::UnknownSpace`].
        pub async fn rows_range(
            &self,
            table: &str,
            after: Option<&[u8]>,
            limit: usize,
        ) -> Result<Vec<(Vec<u8>, Row)>> {
            let stream = self.opening.stream();
            let start = after.map_or(Bound::Unbounded, |key| Bound::Excluded(key.to_vec()));
            self.space
                .read(|replica| {
                    let Some(rows) =
                        records_state(replica, &stream).and_then(|s| s.tables().get(table))
                    else {
                        return Vec::new();
                    };
                    rows.range((start, Bound::Unbounded))
                        .filter_map(|(key, cells)| Some((key.clone(), visible(cells)?)))
                        .take(limit)
                        .collect()
                })
                .await
        }

        /// The visible rows of a table whose keys start with `prefix`, in
        /// key order.
        ///
        /// # Errors
        ///
        /// [`crate::Error::UnknownSpace`].
        pub async fn rows_with_prefix(
            &self,
            table: &str,
            prefix: &[u8],
        ) -> Result<BTreeMap<Vec<u8>, Row>> {
            let stream = self.opening.stream();
            self.space
                .read(|replica| {
                    let Some(rows) =
                        records_state(replica, &stream).and_then(|s| s.tables().get(table))
                    else {
                        return BTreeMap::new();
                    };
                    rows.range(prefix.to_vec()..)
                        .take_while(|(key, _)| key.starts_with(prefix))
                        .filter_map(|(key, cells)| Some((key.clone(), visible(cells)?)))
                        .collect()
                })
                .await
        }

        /// Observes a table's rows, as [`Records::rows`] reads them. Every
        /// observer of the same table shares one reader.
        pub fn observe_rows(&self, table: &str) -> Observed<BTreeMap<Vec<u8>, Row>> {
            let stream = self.opening.stream();
            let records = self.clone();
            let name = table.to_owned();
            self.space.device.observed(
                Some(key(&self.space, &stream, "rows", &[table.as_bytes()])),
                &self.space,
                Scope::stream(&self.space, stream),
                move |_| {
                    let (records, name) = (records.clone(), name.clone());
                    async move { records.rows(&name).await }
                },
            )
        }

        /// Observes one row, as [`Records::row`] reads it: `None` while it
        /// does not show. Every observer of the same row shares one reader.
        pub fn observe_row(&self, table: &str, row: &[u8]) -> Observed<Option<Row>> {
            let stream = self.opening.stream();
            let records = self.clone();
            let (name, row_key) = (table.to_owned(), row.to_vec());
            self.space.device.observed(
                Some(key(&self.space, &stream, "row", &[table.as_bytes(), row])),
                &self.space,
                Scope::stream(&self.space, stream),
                move |_| {
                    let (records, name, row_key) = (records.clone(), name.clone(), row_key.clone());
                    async move { records.row(&name, &row_key).await }
                },
            )
        }

        /// Writes the cells `write` sets, as [`Records::write`] does, and
        /// returns a [`Receipt`] for the change.
        ///
        /// # Errors
        ///
        /// As [`Records::write`].
        pub async fn write_with_receipt(
            &self,
            write: impl FnOnce(&mut Transaction),
        ) -> Result<Receipt> {
            let mut transaction = Transaction::default();
            write(&mut transaction);
            let unit = self.write_unit(transaction).await?;
            Ok(Receipt::new(&self.space, unit))
        }
    }
}

#[cfg(feature = "adapter-blobs")]
mod blobs {
    use super::{Duration, Error, Observed, Result, Scope, Space, StreamId, key};
    use crate::client::{Blob, BlobId, Blobs, Read};
    use tokio::sync::broadcast::error::RecvError;

    /// How long [`Blobs::get_when_available`] waits before it tries again
    /// when nothing in the space changed: a connection made meanwhile, or
    /// bytes that reached a peer after their unit, change nothing this
    /// device sees.
    const AVAILABLE_AGAIN: Duration = Duration::from_secs(1);

    /// Where a blob's bytes stand on this device, from [`Blobs::status`].
    /// [`Blobs::local`] tells whether a blob the device holds is kept or
    /// cached.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    #[non_exhaustive]
    pub enum BlobStatus {
        /// The device holds the bytes whole, kept or cached: a read gives
        /// them at once, with no connection.
        Readable,
        /// A peer or member is sending them: `done` of `total` bytes.
        Fetching {
            /// The bytes fetched so far, by share of the object.
            done: u64,
            /// The blob's size.
            total: u64,
        },
        /// The device does not hold them, and a peer or a member of the
        /// space is connected: a read fetches them now. The device never
        /// fetched them, or dropped them since.
        Absent,
        /// The device does not hold them, and neither a peer nor a member
        /// of the space is connected, so a read cannot fetch them now. A
        /// blob whose key has not arrived is [`BlobStatus::KeysPending`].
        Missing,
        /// The device cannot open the blob yet: the key of the state its
        /// bytes, or the change that adds it, are sealed under has not
        /// reached this device. It opens once a member or a peer delivers
        /// that key; connecting changes nothing until then.
        KeysPending,
        /// The device held them as a held object, and its file changed or
        /// is gone (at-rest.md, "Held objects"). They stay fetchable from
        /// peers and members.
        Withdrawn,
    }

    /// Why a blob's bytes are or are not readable on this device now, from
    /// [`Blobs::availability`]. A read that fails with `Missing` is
    /// explained by asking, and a screen can show it before any read.
    /// Kept in memory: nothing is sent to answer it, and a device opened
    /// again starts from what its connections say from then on.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    #[non_exhaustive]
    pub enum Availability {
        /// Every byte is on this device: a read gives them with no
        /// connection.
        Here,
        /// A peer or a member that takes this space's requests is
        /// connected, and none has said it lacks the blob: a read asks
        /// for it.
        Reachable,
        /// Nothing is connected that could send it: a read fails with
        /// `Missing` at once. It may change when a peer or a member
        /// connects.
        NoSource,
        /// Every source connected for the space was asked, on its current
        /// connection, and none serves it: a peer answered that it does
        /// not hold it, or a member that it does not, or what they sent
        /// failed its checks. Its author's device has not uploaded it
        /// yet, or nobody keeps it any more. It is what each connection
        /// said when it was last asked: nothing tells this device that a
        /// source has received the bytes since, so a read is what asks
        /// again, and the answer changes once a source serves a chunk of
        /// the blob or says it holds it. It is forgotten when another
        /// source connects, or a connection is made again, and when the
        /// bytes arrive on this device.
        NotAtSources,
        /// The bytes cannot be opened yet: the key of the state they, or
        /// the change that adds the blob, are sealed under has not reached
        /// this device (`Sealed`). It ends by itself once a member or a
        /// peer delivers that key; connecting changes nothing until then.
        KeyPending,
    }

    impl Space {
        /// A blob stream of the space, once this device holds it: at once
        /// if it does, else as soon as a change of it arrives, for at most
        /// `within`.
        ///
        /// # Errors
        ///
        /// [`crate::Error::Timeout`] when it has not arrived in time;
        /// [`crate::Error::Invalid`] for a stream of another kind.
        pub async fn blobs_when_available(&self, id: StreamId, within: Duration) -> Result<Blobs> {
            self.when_available(within, || self.blobs(id)).await
        }
    }

    impl Blobs {
        /// Where a blob's bytes stand on this device: readable, being
        /// fetched, absent, missing or withdrawn.
        ///
        /// # Errors
        ///
        /// [`Error::Invalid`] when the stream holds no blob of this ID.
        pub async fn status(&self, id: BlobId) -> Result<BlobStatus> {
            let stream = self.opening().stream();
            let entry = match self.entry(id).await {
                Ok(entry) => entry,
                // Not listed yet, while a change of the stream waits for its
                // key: it may be the one that adds the blob.
                Err(error @ Error::Invalid(_)) => {
                    let awaits = self
                        .space()
                        .read(|replica| replica.stream_awaits_keys(&stream))
                        .await
                        .unwrap_or(false);
                    return if awaits {
                        Ok(BlobStatus::KeysPending)
                    } else {
                        Err(error)
                    };
                }
                Err(error) => return Err(error),
            };
            // A blob stored in this space opens under its object's state; a
            // reference carries its own key.
            let awaits_key = entry.reference.is_none()
                && self
                    .space()
                    .read(|replica| replica.object_awaits_key(&entry.object))
                    .await
                    .unwrap_or(false);
            if self.holds_entry(&entry).await {
                return Ok(if awaits_key {
                    BlobStatus::KeysPending
                } else {
                    BlobStatus::Readable
                });
            }
            let engine = self.space().device.engine();
            let mut object_id = [0; 32];
            object_id.copy_from_slice(&entry.object[..32]);
            if engine.is_withdrawn(&self.space().id().event(), &object_id) {
                return Ok(BlobStatus::Withdrawn);
            }
            Ok(match self.fetch_progress(entry.object, entry.size).await {
                Some(done) => BlobStatus::Fetching {
                    done,
                    total: entry.size,
                },
                None if awaits_key => BlobStatus::KeysPending,
                None if self.can_fetch() => BlobStatus::Absent,
                None => BlobStatus::Missing,
            })
        }

        /// Why a blob's bytes are or are not readable on this device now:
        /// here, reachable, no source connected, not at the sources
        /// connected, or waiting for a key ([`Availability`]). It asks
        /// nothing of any connection: it reads what the device holds and
        /// what its connections heard, as a read would find it.
        ///
        /// A read that fails with `Missing` is [`Availability::NoSource`]
        /// or [`Availability::NotAtSources`] by the time it returns, unless
        /// something connected meanwhile: the first waits for a
        /// connection, the second for the blob's author or another member
        /// to bring the bytes to a source. [`Availability::NotAtSources`]
        /// does not change by itself when one has: a read asks again, and
        /// ends as the last one did while the sources still lack the blob.
        ///
        /// # Errors
        ///
        /// [`Error::Invalid`] when the stream holds no blob of this ID and
        /// none of its changes waits for a key.
        pub async fn availability(&self, id: BlobId) -> Result<Availability> {
            let entry = match self.entry(id).await {
                Ok(entry) => entry,
                // Not listed yet, while a change of the stream waits for its
                // key: it may be the one that adds the blob.
                Err(error @ Error::Invalid(_)) => {
                    let stream = self.opening().stream();
                    let awaits = self
                        .space()
                        .read(|replica| replica.stream_awaits_keys(&stream))
                        .await
                        .unwrap_or(false);
                    return if awaits {
                        Ok(Availability::KeyPending)
                    } else {
                        Err(error)
                    };
                }
                Err(error) => return Err(error),
            };
            // A blob stored in this space opens under its object's state; a
            // reference carries its own key.
            if entry.reference.is_none()
                && self
                    .space()
                    .read(|replica| replica.object_awaits_key(&entry.object))
                    .await
                    .unwrap_or(false)
            {
                return Ok(Availability::KeyPending);
            }
            if self.holds_entry(&entry).await {
                return Ok(Availability::Here);
            }
            // The test a read makes before it asks, and while it waits.
            if !self.has_source() {
                return Ok(Availability::NoSource);
            }
            let space = self.space().id().event();
            Ok(
                if self
                    .space()
                    .device
                    .engine()
                    .fetches()
                    .lacked(&space, &entry.object)
                {
                    Availability::NotAtSources
                } else {
                    Availability::Reachable
                },
            )
        }

        /// Whether the change that put a blob is durable, as
        /// [`Space::is_durable`] counts changes: false while this device
        /// put it and that change still waits for an acknowledgement. A
        /// blob another device put is durable here. The answer outlives a
        /// reopen: the device's record of what is not yet acknowledged is
        /// kept in its store.
        ///
        /// It is about the change, not the bytes. An acknowledgement
        /// covers events alone. This device uploads a blob's bytes to a
        /// peer before it sends the peer the change, so a change that a
        /// peer acknowledged to this device normally has its bytes there;
        /// but in a space with no always-on peer, or whose peer this
        /// device has not heard since it opened, a member's
        /// acknowledgement makes the change durable, and a member fetches
        /// a blob's bytes only when it reads the blob. There a durable
        /// put says that another device knows of the blob, and nothing of
        /// who holds its bytes.
        ///
        /// An application must not delete its own copy of a file because
        /// its put is durable. What tells it that another party holds the
        /// bytes is [`Blobs::local`]: a blob this device put is
        /// [`BlobState::Kept`](crate::BlobState::Kept) until an always-on
        /// peer has answered that it holds the bytes and has acknowledged
        /// the change, and [`BlobState::Cached`](crate::BlobState::Cached)
        /// from then on, unless the application asked to keep it. In a
        /// space with no always-on peer it stays kept, and this device's
        /// copy may be the only one.
        ///
        /// [`Event::PendingChanges`](crate::Event::PendingChanges) tells
        /// when to ask again.
        ///
        /// # Errors
        ///
        /// [`Error::Invalid`] when the stream holds no blob of this ID.
        pub async fn is_durable(&self, id: BlobId) -> Result<bool> {
            let unit = self
                .units()
                .await?
                .into_iter()
                .find_map(|(handle, unit)| (handle == id).then_some(unit))
                .ok_or(Error::Invalid("the stream holds no blob of this ID"))?;
            let space = self.space().id().event();
            let outbox = self.space().device.engine().outbox(&space).await;
            Ok(!outbox.contains(&unit))
        }

        /// The blobs of the stream whose put is not durable yet, as
        /// [`Blobs::is_durable`] says: those this device put whose change
        /// still waits for an acknowledgement, ascending by ID. After a
        /// reopen it lists what the device offers once it connects, with
        /// the bytes it uploads to a peer first. A blob that is not listed
        /// is not thereby held by anyone else: see [`Blobs::is_durable`].
        ///
        /// # Errors
        ///
        /// As [`Blobs::list`].
        pub async fn pending(&self) -> Result<Vec<BlobId>> {
            let space = self.space().id().event();
            let outbox = self.space().device.engine().outbox(&space).await;
            if outbox.is_empty() {
                return Ok(Vec::new());
            }
            Ok(self
                .units()
                .await?
                .into_iter()
                .filter(|(_, unit)| outbox.contains(unit))
                .map(|(id, _)| id)
                .collect())
        }

        /// Each current blob of the stream, with the event ID of the unit
        /// that put it.
        async fn units(&self) -> Result<Vec<(BlobId, frasil_events::EventId)>> {
            let stream = *self.id().as_bytes();
            self.space()
                .read(|replica| {
                    replica
                        .stream(&stream)
                        .and_then(|runtime| {
                            runtime
                                .as_any()
                                .downcast_ref::<frasil_units::runtime::Stream<frasil_adapter_blobs::Blobs>>()
                        })
                        .map(|blobs| {
                            blobs
                                .state()
                                .slots()
                                .iter()
                                .filter(|(_, slot)| slot.entry.is_some())
                                .map(|(handle, slot)| {
                                    (
                                        BlobId::from_bytes(*handle),
                                        frasil_events::EventId(slot.stamp.event_id),
                                    )
                                })
                                .collect()
                        })
                        .unwrap_or_default()
                })
                .await
        }

        /// A blob's bytes, as [`Blobs::get`] reads them with
        /// [`Read::new`], within a deadline: at once when this device holds
        /// them, else fetched into the cache, for at most `within`. It
        /// waits the whole time for a blob that nothing connected can send
        /// yet: while no peer or member is connected, and while one is
        /// that does not hold the blob, so that a fetch gets nowhere, it
        /// tries again when the space changes and every second, until the
        /// blob is here or the time is up.
        /// A read that fetches nothing writes nothing to the store.
        ///
        /// A blob whose bytes failed their checks as every connected
        /// party sent them is waited for too, while another party could
        /// still send it: a connection being made, a peer the device
        /// keeps for the space that is not connected, or any other member
        /// of the space. Only in a space whose one member is this device,
        /// with every peer it keeps connected, does such a failure end the
        /// wait at once.
        ///
        /// # Errors
        ///
        /// [`Error::Timeout`] when the bytes are not here in time; as
        /// [`Blobs::get`], but for a fetch that stopped moving or that the
        /// connected parties do not serve, which is tried again;
        /// `ObjectMismatch` or `Malformed` at once when no other party
        /// could send the blob, and otherwise when the time is up, if
        /// that is how the last fetch ended.
        pub async fn get_when_available(&self, id: BlobId, within: Duration) -> Result<Vec<u8>> {
            let engine = self.space().device.engine();
            let space = self.space().id().event();
            // Subscribed before the first attempt, so that nothing that
            // arrives between two attempts is missed.
            let mut notices = engine.subscribe();
            let mut arrivals = engine.subscribe_arrivals();
            let deadline = self.space().device.sleep(within);
            tokio::pin!(deadline);
            let read = Read::new();
            // What the connected parties sent last failed its checks.
            let mut refused = None;
            loop {
                // A fetch under way when the time is up is dropped, and
                // ends as a cancelled read does.
                let got = tokio::select! {
                    () = &mut deadline => return Err(refused.unwrap_or(Error::Timeout)),
                    got = self.get(id, &read) => got,
                };
                match got {
                    Ok(Some(bytes)) => return Ok(bytes),
                    // Not here, and not fetched for now.
                    Ok(None) | Err(Error::Timeout | Error::Class("Missing")) => refused = None,
                    // Every connection of the space gave the blob up. A
                    // party that is not connected yet may still hold it
                    // right: the wait goes on for one.
                    Err(error @ Error::Class("ObjectMismatch" | "Malformed")) => {
                        // Within the time too: the look takes the
                        // device's lock.
                        let others = tokio::select! {
                            () = &mut deadline => return Err(error),
                            others = self.others_may_serve() => others,
                        };
                        if !others {
                            return Err(error);
                        }
                        refused = Some(error);
                    }
                    Err(error) => return Err(error),
                }
                let again = self.space().device.sleep(AVAILABLE_AGAIN);
                tokio::pin!(again);
                loop {
                    tokio::select! {
                        () = &mut deadline => return Err(refused.unwrap_or(Error::Timeout)),
                        () = &mut again => break,
                        notice = notices.recv() => match notice {
                            Ok(notice) if notice.space == space => break,
                            Ok(_) => {}
                            Err(RecvError::Lagged(_)) => break,
                            Err(RecvError::Closed) => return Err(Error::Timeout),
                        },
                        arrival = arrivals.recv() => match arrival {
                            Ok((from, _)) if from == space => break,
                            Ok(_) => {}
                            Err(RecvError::Lagged(_)) => break,
                            Err(RecvError::Closed) => return Err(Error::Timeout),
                        },
                    }
                }
            }
        }

        /// Observes the blobs the stream holds, as [`Blobs::list`] reads
        /// them. Every observer of the stream shares one reader.
        pub fn observe_list(&self) -> Observed<Vec<Blob>> {
            let stream = self.opening().stream();
            let space = self.space();
            let blobs = self.clone();
            space.device.observed(
                Some(key(space, &stream, "list", &[])),
                space,
                Scope::stream(space, stream),
                move |_| {
                    let blobs = blobs.clone();
                    async move { blobs.list().await }
                },
            )
        }

        /// Observes a blob's [`status`](Blobs::status), as its bytes arrive
        /// or are withdrawn. Every observer of the blob shares one reader.
        pub fn observe_status(&self, id: BlobId) -> Observed<BlobStatus> {
            let stream = self.opening().stream();
            let space = self.space();
            let blobs = self.clone();
            space.device.observed(
                Some(key(space, &stream, "status", &[id.as_bytes()])),
                space,
                Scope::stream(space, stream).with_objects(),
                move |_| {
                    let blobs = blobs.clone();
                    async move { blobs.status(id).await }
                },
            )
        }
    }
}

#[cfg(feature = "adapter-blobs")]
pub use blobs::{Availability, BlobStatus};
