//! Leaving a space, and forgetting it on this device (at-rest.md,
//! "Forgetting a log, and re-keying").

use super::{Space, SpaceId};
use crate::error::{Error, Result};
use frasil_space::{Level, MemberRef};

impl Space {
    /// Forgets the space on this device: its log, streams and keys at rest
    /// go, and [`Device::spaces`](super::Device::spaces) no longer lists it
    /// (at-rest.md, "Forgetting a log, and re-keying"). The roster does not
    /// change: other members still count this device as a member, and
    /// writers still seal for it, until an administrator removes it. Use it
    /// once this device was removed ([`Event::Removed`](super::Event::Removed)),
    /// or to drop a space this device no longer wants to hold. Changes not
    /// yet durable at a peer are lost.
    ///
    /// The space stays forgotten. While the roster still grants this
    /// device, directly or through its person, the space goes on the
    /// device's forgotten list, at rest, with the grants it does so by
    /// (admission.md, 3.10 Welcomes, "The forgotten list"). A welcome that
    /// rests on those grants does not bring the space back: not one still
    /// waiting at the device that granted it, which hands it over when the
    /// two next meet over a member connection, nor one still in the device
    /// mailbox at a peer, which
    /// [`Device::receive_welcomes_via_peer`](super::Device::receive_welcomes_via_peer)
    /// collects from the mailbox's start, nor a later key delivery to this
    /// device. Only a new grant of this device or its person, which an
    /// administrator signs after this call, brings it back, and takes it
    /// off the list. [`Device::forgotten_spaces`](super::Device::forgotten_spaces)
    /// lists these spaces, and
    /// [`Device::unblock_forgotten`](super::Device::unblock_forgotten) lets
    /// the next welcome of one bring it back. A space kept in memory only
    /// is on the list in memory only, until the device closes.
    ///
    /// # Errors
    ///
    /// The store's.
    pub async fn forget(&self) -> Result<()> {
        let space = self.id().event();
        self.device().engine().forget_by_choice(&space).await?;
        self.device().unpresent(&space);
        Ok(())
    }

    /// Leaves the space, then forgets it on this device. An administering
    /// device removes its person, when its person is a member, which ends
    /// every device's path through the person, then itself; the space
    /// rotates its keys for the person's removal, and another writer heals
    /// after its own (roster.md, "The event alone"). Once a connected peer
    /// holds the removals, the device forgets the space as
    /// [`Space::forget`] does, with no entry on the forgotten list: the
    /// roster no longer reaches this device, so the welcome it was
    /// admitted by brings nothing back, and an administrator's new grant
    /// does. A device that is no longer a member forgets it as soon as what
    /// it wrote is durable.
    ///
    /// In an unhosted space only another member's device can hold the
    /// removals: an administering device leaves only while a device the
    /// space still grants after them is connected (another device of its
    /// own person does not count when the leave removes the person), and
    /// forgets the space once such a device acknowledged them. From the
    /// moment the removals are signed this device is no member: the space
    /// is read-only here. If none acknowledges them within 30 seconds, the
    /// call fails and the space stays, read-only; calling `leave` again
    /// finishes once a member holds them. A member that does not
    /// administer sends its leave request only to administering devices
    /// connected now, which take it only if it reaches them then
    /// (ext-unhosted-spaces.md, "Leaving").
    ///
    /// Only an administering device signs roster events. A device that
    /// does not administer sends leave requests to the administering
    /// devices instead, one for its own device member and one for its
    /// person, each that the roster holds, and from then on writes nothing
    /// there (admission.md, 3.17 Leave requests): an administering device
    /// that may remove the member removes it after its rank delay. A
    /// request for its person removes the person, which ends every
    /// device's path through the person; a device of the person's that is
    /// also a device member, or is in through another path, stays in. The
    /// person's other devices write on until that removal reaches them,
    /// and then read it as any removal of their person. The space stays on
    /// this device until it is removed, or until it
    /// [forgets](Space::forget) it. A device raised to `administer` while
    /// its request waits writes again and leaves as an administrator does,
    /// and an administering device of a rank at least its own may still
    /// act on its request.
    ///
    /// In a hosted space the device keeps its requests as deposits in the
    /// administering devices' device mailboxes at every peer it knows for
    /// the space: those that granted it the space on a connection, open or
    /// closed, and those [`Space::known_peers`] lists; a peer it connected
    /// to that never granted it the space is not one, and the device waits
    /// up to 10 seconds for the answer of a connection open now that has
    /// not answered the space yet. They are kept at rest in the commit
    /// that records that it left, so a restart loses none, and are
    /// deposited at once at the peers connected now and by the device's
    /// upkeep at the others, again until a peer takes each, for up to 30
    /// days (transport.md, "A sender keeps what was refused"). `Ok` means
    /// the requests are kept to go, or, with the ephemeral channel, were
    /// sent: not that an administering device took them, nor that it
    /// will act. [`Event::Delayed`](super::Event::Delayed) reports a
    /// deposit that a peer did not take at once,
    /// [`Event::Delivered`](super::Event::Delivered) one taken later, and
    /// [`Event::Undelivered`](super::Event::Undelivered) one given up;
    /// each names the peer, not the space. [`Event::Removed`](super::Event::Removed)
    /// reports the removal. A device that left may call `leave` again
    /// until it is removed: it signs its requests again and keeps them to
    /// go as the first time, and drops the deposits of its earlier request
    /// that it still keeps, when it made that request since it opened.
    ///
    /// # Errors
    ///
    /// [`Error::NotAllowed`] for the last administering device, which hands
    /// `administer` to another device first, and for a device that does
    /// not administer and that the roster holds neither as a device member
    /// nor through its person;
    /// [`Error::Connection`] when no connected peer holds the
    /// removals within 30 seconds: the space stays on this device, and a
    /// later call finishes leaving; the store's.
    /// [`Error::Unhosted`] in an unhosted space with no device connected
    /// that the space grants after the removals (no administering one, for
    /// a member that does not administer): nothing is signed, and the space
    /// stays; [`Error::Connection`] in an unhosted space when no such
    /// member acknowledged the removals within 30 seconds.
    /// [`Error::Connection`] in a hosted space, for a member that does not
    /// administer, when the device knows no peer of the space and no
    /// administering device is connected to take the request on the
    /// ephemeral channel: nothing is signed or recorded, and the device
    /// writes on; and when the ephemeral channel was the only way and the
    /// request could not be sent on it: the device writes nothing more
    /// there, and may ask again.
    pub async fn leave(&self) -> Result<()> {
        let engine = self.device().engine();
        let space = self.id().event();
        let me = engine.device_id();
        match self.level().await {
            None => {}
            Some(Level::Administer) => {
                let person = engine.person().await;
                let (others, person_in, device_in) = engine
                    .read(&space, |replica| {
                        // Only device members administer: a person's
                        // grant is at most `write`.
                        let others = replica
                            .devices()
                            .iter()
                            .any(|(device, level)| *level == Level::Administer && *device != me);
                        let roster = replica.roster();
                        (
                            others,
                            person.is_some_and(|p| roster.is_in(&MemberRef::person(p))),
                            roster.is_in(&MemberRef::device(me)),
                        )
                    })
                    .await?;
                if !others {
                    return Err(Error::NotAllowed(
                        "the last administering device stays: grant administer to another device first",
                    ));
                }
                // In an unhosted space only a member holds the removal, so
                // one that stays a member must be connected before it is
                // signed (ext-unhosted-spaces.md, "Leaving").
                if engine.is_unhosted(&space).await {
                    let leaving = match (person, person_in) {
                        (Some(person), true) => engine.person_devices(&person).await,
                        _ => Vec::new(),
                    };
                    let connected = engine.links().connected(&space);
                    let holders = engine
                        .read(&space, |replica| {
                            let roster = replica.roster();
                            connected
                                .iter()
                                .filter(|device| **device != me)
                                .any(|device| {
                                    roster.is_in(&MemberRef::device(*device))
                                        || (!leaving.contains(device)
                                            && replica.level_of(device).is_some())
                                })
                        })
                        .await?;
                    if !holders {
                        return Err(Error::Unhosted(
                            "no other member's device is connected to hold this device's removal; the space stays",
                        ));
                    }
                    // Before the removal is signed, so that no member
                    // connection detaches before a member holds it.
                    engine.note_leaving(space, &[]).await;
                }
                let mut removals = Vec::new();
                let removed: Result<()> = async {
                    if let (Some(person), true) = (person, person_in) {
                        removals.push(engine.remove(space, MemberRef::person(person)).await?);
                    }
                    if device_in {
                        removals.push(engine.remove(space, MemberRef::device(me)).await?);
                    }
                    Ok(())
                }
                .await;
                // A removal that failed leaves nothing to wait for, unless
                // one was signed.
                if let Err(error) = removed {
                    if removals.is_empty() {
                        engine.end_leaving(&space).await;
                    } else if engine.is_unhosted(&space).await {
                        engine.note_leaving(space, &removals).await;
                    }
                    return Err(error);
                }
                if engine.is_unhosted(&space).await {
                    engine.note_leaving(space, &removals).await;
                }
                self.device().present(space);
            }
            Some(_) => return self.request_leave().await,
        }
        if engine.is_unhosted(&space).await {
            self.removal_held().await?;
        } else {
            self.flush().await?;
        }
        engine.forget_space(&space).await?;
        self.device().unpresent(&space);
        Ok(())
    }

    /// Asks the space's administering devices to remove this device's own
    /// device member and its person, each that the roster holds, and from
    /// now on writes nothing there (admission.md, 3.17 Leave requests).
    /// With ext-guests.md, a space kept in memory only is forgotten at
    /// once. A device that is `Left` already asks again.
    ///
    /// In a space shown to peers, a deposit of each item at each peer the
    /// device knows for the space is kept in the commit that records
    /// `Left`, attempted at once at the peers connected now, and by the
    /// device's upkeep at the others (transport.md, "A sender keeps what
    /// was refused").
    ///
    /// # Errors
    ///
    /// [`Error::NotAllowed`] for a device that administers the space, which
    /// steps down instead, and for a device that the roster holds neither
    /// as a device member nor through its person; [`Error::Connection`]
    /// when there is no way to send the request: no peer of the space to
    /// keep it for, and no administering device connected over the
    /// ephemeral channel, when nothing is signed or recorded; or when the
    /// ephemeral channel was the only way and the request could not be
    /// sent on it.
    async fn request_leave(&self) -> Result<()> {
        let engine = self.device().engine();
        let space = self.id().event();
        // An administering device connected now, over a member
        // connection, takes the request on the ephemeral channel.
        let connected = engine.links().connected(&space);
        let reached = self
            .read(|replica| {
                replica.devices().into_iter().any(|(device, level)| {
                    level == Level::Administer && connected.contains(&device)
                })
            })
            .await?;
        let ephemeral = cfg!(feature = "ephemeral") && reached;
        // In an unhosted space the request reaches only an administering
        // device connected now, over the ephemeral channel: nothing is
        // deposited, and with none connected nothing is signed or recorded
        // (ext-unhosted-spaces.md, "Leaving").
        let unhosted = engine.is_unhosted(&space).await;
        if unhosted {
            if !cfg!(feature = "ephemeral") {
                return Err(Error::Unhosted(
                    "a leave request reaches an administrator over the ephemeral channel, which this build lacks",
                ));
            }
            if !reached {
                return Err(Error::Unhosted(
                    "no administering device of the space is connected to take the leave request",
                ));
            }
        }
        let peers = if unhosted {
            Vec::new()
        } else {
            self.leave_peers().await?
        };
        // No way to send means no `Left` (admission.md, 3.17 Leave
        // requests).
        if peers.is_empty() && !ephemeral {
            return Err(Error::Connection(
                "this device knows no peer of the space to keep the leave request for, and no administering device is connected to take it: nothing was signed or recorded, and the device writes on".into(),
            ));
        }
        let (leaving, kept) = engine.leave_via(space, &peers).await?;
        // Sent on the ephemeral channel is all this device can know: a
        // frame may be lost, and no one carries it later.
        if peers.is_empty() && !leaving.sent {
            return Err(Error::Connection(
                "the leave request could not be sent to a connected administering device; this device writes nothing more there, and may ask again or forget the space".into(),
            ));
        }
        // The deposits kept, attempted at once at the peers connected now;
        // the device's upkeep attempts the others. Those of an earlier
        // request that were kept in memory go, as those at rest did.
        #[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
        {
            let at_rest = kept.at_rest;
            self.device().drop_unkept(&kept.dropped);
            if !at_rest {
                for (id, record) in &kept.kept {
                    self.device().keep_deposit(id, record, false).await?;
                }
            }
            let connected: Vec<String> = self
                .device()
                .peers()
                .iter()
                .filter(|peer| peer.status().connected)
                .map(|peer| crate::links::origin(peer.url()).to_owned())
                .collect();
            for (id, record) in kept.kept {
                if connected.contains(&record.peer) {
                    let _ = self.device().first_attempt(id, record, at_rest).await;
                }
            }
        }
        #[cfg(not(any(feature = "server", feature = "iroh", feature = "server-socket")))]
        let _ = kept;
        Ok(())
    }

    /// The peers this device keeps a leave request for: the always-on peers
    /// of the space it knows (admission.md, 3.17 Leave requests, "How the
    /// leaver sends"). Those are the peers that granted it the space on a
    /// connection, open, connecting again or closed, and on a connection
    /// still open that it opened to follow the space, and those its `peers`
    /// record names (`Space::known_peers`):
    /// the hints of the welcome it was admitted by and every peer that
    /// granted it the space before. A peer it connected to that never
    /// granted it the space is not one; for a connection open now that has
    /// not answered the space yet, it waits up to 10 seconds for the
    /// answer. Each once, by origin. None for a
    /// space it shows no peer (ext-unhosted-spaces.md, "The client's
    /// rule"), and none in a build that reaches no peer.
    async fn leave_peers(&self) -> Result<Vec<String>> {
        #[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
        {
            let device = self.device();
            let engine = device.engine();
            let space = self.id().event();
            if !engine.shown_to_peers(&space).await {
                return Ok(Vec::new());
            }
            // A connection that has not answered the space yet answers in
            // a moment: whether it grants it decides whether it is one.
            const ANSWERED_WITHIN: std::time::Duration = std::time::Duration::from_secs(10);
            const STEP: std::time::Duration = std::time::Duration::from_millis(50);
            let mut waited = std::time::Duration::ZERO;
            while waited < ANSWERED_WITHIN
                && device
                    .peers()
                    .iter()
                    .chain(&device.inner.moves.scoped_to(&space))
                    .any(|peer| peer.answering(&space))
            {
                device.sleep(STEP).await;
                waited += STEP;
            }
            let urls: Vec<String> = device
                .peers()
                .iter()
                .chain(&device.inner.moves.scoped_to(&space))
                .filter(|peer| peer.served(&space))
                .map(|peer| peer.url().to_owned())
                .chain(engine.kept_peers(&space).await?.ordered())
                .collect();
            let mut peers: Vec<String> = Vec::new();
            for url in urls {
                let origin = crate::links::origin(&url);
                // A `deposit` record names its peer by an origin of 1 to
                // 512 bytes (at-rest.md, "Tables").
                if (1..=frasil_store::tables::MAX_PEER_URL).contains(&origin.len())
                    && !peers.iter().any(|kept| kept == origin)
                {
                    peers.push(origin.to_owned());
                }
            }
            Ok(peers)
        }
        #[cfg(not(any(feature = "server", feature = "iroh", feature = "server-socket")))]
        Ok(Vec::new())
    }

    /// Waits, for at most 30 seconds, until a device the unhosted space
    /// still grants has acknowledged this device's removal
    /// (ext-unhosted-spaces.md, "Leaving").
    async fn removal_held(&self) -> Result<()> {
        const HELD_WITHIN: std::time::Duration = std::time::Duration::from_secs(30);
        const STEP: std::time::Duration = std::time::Duration::from_millis(50);
        let engine = self.device().engine();
        let space = self.id().event();
        engine.note_leaving(space, &[]).await;
        let mut waited = std::time::Duration::ZERO;
        while !engine.removal_held(&space).await {
            if waited >= HELD_WITHIN {
                return Err(Error::Connection(
                    "no other member's device holds this device's removal yet; the space stays, read-only, and leaving again finishes once one does"
                        .into(),
                ));
            }
            self.device().sleep(STEP).await;
            waited += STEP;
        }
        Ok(())
    }
}

impl super::Device {
    /// The spaces this device [forgot](Space::forget) while their rosters
    /// granted it, the one forgotten longest ago first: its forgotten list
    /// (admission.md, 3.10 Welcomes, "The forgotten list"). A welcome that
    /// rests on the grants the device forgot one of these under does not
    /// bring it back; an administrator's new grant of this device or its
    /// person does, and takes it off the list. The list holds at most
    /// 4,096 spaces, the one forgotten longest ago out first.
    pub async fn forgotten_spaces(&self) -> Vec<SpaceId> {
        self.engine()
            .forgotten_spaces()
            .await
            .into_iter()
            .map(SpaceId::of)
            .collect()
    }

    /// Takes `space` off the forgotten list, so that the next welcome of it
    /// brings it back once its checks pass, as for any space. That welcome
    /// is one still in this device's mailbox at a peer, or one the device
    /// that granted it still keeps waiting, which it hands over on the next
    /// member connection between the two. The granting device keeps its
    /// welcome waiting until it sees an event this device signed in the
    /// space after the grant, for at most `welcome_retention` (30 days),
    /// so a space forgotten before this device signed there comes back on
    /// the next member connection with the granting device; one it signed
    /// in comes back only from a copy at a peer, or on a new grant
    /// (admission.md, 3.10 Welcomes, "A welcome that waits" and "The
    /// forgotten list"). When the space was on the list,
    /// the device's next upkeep collects its mailbox at each connected peer
    /// from the start again, as `Device::receive_welcomes_via_peer` does,
    /// so a copy still there brings the space back with nothing more to
    /// do. Returns whether the space was on the list.
    ///
    /// # Errors
    ///
    /// The store's.
    pub async fn unblock_forgotten(&self, space: SpaceId) -> Result<bool> {
        let was = self.engine().unforget(&space.event()).await?;
        #[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
        if was {
            for peer in self.peers() {
                peer.rewind_collected();
            }
        }
        Ok(was)
    }
}
