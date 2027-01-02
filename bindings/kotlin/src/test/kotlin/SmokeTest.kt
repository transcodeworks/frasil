import frasil.Arrival
import frasil.ArrivalListener
import frasil.BlobLocal
import frasil.BlobState
import frasil.BlobStatus
import frasil.BlobStatusListener
import frasil.CheckpointListener
import frasil.CheckpointPolicy
import frasil.CheckpointReport
import frasil.Device
import frasil.DeviceFeatures
import frasil.DeviceOptions
import frasil.DurableListener
import frasil.FrasilException
import frasil.HeldWelcome
import frasil.KeySetListener
import frasil.KeySetReport
import frasil.PeerConnectionListener
import frasil.PeerConnectionReport
import frasil.WelcomeListener
import frasil.WelcomePolicy
import frasil.ReadOptions
import frasil.SyncListener
import frasil.SyncState
import frasil.SyncStatus
import frasil.UpdateState
import frasil.WriteState
import java.util.concurrent.CopyOnWriteArrayList
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** Waits up to ten seconds until something heard passes [check]. */
private suspend fun <T> CopyOnWriteArrayList<T>.until(check: (T) -> Boolean): T {
    repeat(200) {
        firstOrNull(check)?.let { return it }
        delay(50)
    }
    error("nothing heard in time: $this")
}

class SmokeTest {
    @Test fun aDeviceHoldsASpaceAndItsBlobs() = runBlocking {
        val device = Device.openInMemory(ByteArray(32) { 1 }, DeviceOptions(blobCache = 1uL shl 20))
        val arrived = CopyOnWriteArrayList<Arrival>()
        val arrivals = device.arrivals(object : ArrivalListener {
            override fun arrived(arrival: Arrival) { arrived.add(arrival) }
        })
        val space = device.createSpace()
        assertEquals(listOf(space.id()), device.spaces())
        arrived.until { it == Arrival.Space(space.id()) }

        // No peer: the space has something unsent.
        val heard = CopyOnWriteArrayList<Boolean>()
        val following = space.observeDurable(object : DurableListener {
            override fun durable(durable: Boolean) { heard.add(durable) }
            override fun failed(message: String) {}
        })
        assertFalse(heard.until { true })
        assertFalse(space.isDurable())

        val blobs = space.createBlobs()
        val bytes = "hello from Kotlin".toByteArray()
        val blob = blobs.put("hello.txt", bytes)
        assertContentEquals(bytes, blobs.get(blob))
        assertEquals(BlobStatus.Readable, blobs.status(blob))
        val file = java.io.File.createTempFile("frasil", ".txt")
        file.writeBytes(bytes)
        val fromFile = blobs.putFile("file.txt", file.path, null)
        assertContentEquals(bytes, blobs.get(fromFile))
        file.delete()
        val statuses = CopyOnWriteArrayList<BlobStatus>()
        val watching = blobs.observeStatus(blob, object : BlobStatusListener {
            override fun status(status: BlobStatus) { statuses.add(status) }
            override fun failed(message: String) {}
        })
        assertEquals(BlobStatus.Readable, statuses.until { true })
        assertEquals(32, blobs.contentHash(blob)?.size)
        assertContentEquals("from".toByteArray(), blobs.getRange(blob, 6uL, 4uL))
        val read = java.io.File.createTempFile("frasil-get-to-file", null)
        blobs.getToFile(blob, read.path, null)
        assertContentEquals(bytes, read.readBytes())
        read.delete()
        arrived.until { it == Arrival.Stream(space.id(), blobs.id()) }

        // A blob this device put, in a space with no peer: kept, outside the
        // cache's budget, and its change waits for an acknowledgement.
        val local = blobs.local(blob)
        assertEquals(BlobState.KEPT, local.state)
        assertEquals(bytes.size.toULong(), local.size)
        assertTrue(local.bytes > local.size)
        val usage = device.blobCacheUsage()
        assertEquals(1uL shl 20, usage.budget)
        assertEquals(0uL, usage.cached)
        assertTrue(usage.kept >= local.bytes)
        assertFalse(blobs.isDurable(blob))
        assertEquals(listOf(blob, fromFile).sorted(), blobs.pending().sorted())
        blobs.keep(blob, null)
        assertContentEquals(bytes, blobs.get(blob, ReadOptions(local = true)))

        // A reader over it reads any range, and every check has run on a blob
        // that is whole here.
        val reader = blobs.openReader(blob)
        assertEquals(bytes.size.toULong(), reader.fetchSize())
        assertContentEquals("from".toByteArray(), reader.readAt(6uL, 4uL))
        assertContentEquals("Kotlin".toByteArray(), reader.readAt(11uL, 100uL))
        assertEquals(0, reader.readAt(100uL, 1uL).size)
        assertEquals(bytes.size.toULong(), reader.size())
        assertEquals(8uL, reader.readAhead())
        reader.setReadAhead(1000uL)
        assertEquals(64uL, reader.readAhead())
        assertEquals(0uL, reader.windowBytes())
        reader.end()
        reader.close()

        // Dropped, with nothing connected that could send it again: missing.
        blobs.dropLocal(blob)
        assertEquals(BlobLocal(BlobState.ABSENT, 0uL, local.size), blobs.local(blob))
        assertEquals(BlobStatus.Missing, blobs.status(blob))
        assertNull(blobs.get(blob))

        space.pauseSync()
        assertTrue(space.isSyncPaused())
        device.resumeSync(listOf(space.id()))
        assertFalse(space.isSyncPaused())

        listOf(arrivals, following, watching).forEach { it.cancel() }
        device.shutdown()
        device.close()
    }

    @Test fun anAdministratorProposesACheckpointAndFollowsIt() = runBlocking {
        val device = Device.openInMemory(ByteArray(32) { 2 })
        device.setCheckpointPolicy(CheckpointPolicy(propose = false))
        assertEquals(
            CheckpointPolicy(propose = false, forget = false, rosterEvents = 1024uL, frameBytes = 4_194_304uL),
            device.checkpointPolicy(),
        )
        val reports = CopyOnWriteArrayList<CheckpointReport>()
        val following = device.checkpointReports(object : CheckpointListener {
            override fun reported(report: CheckpointReport) { reports.add(report) }
        })
        val keySets = CopyOnWriteArrayList<KeySetReport>()
        val keySetReports = device.keySetReports(object : KeySetListener {
            override fun reported(report: KeySetReport) { keySets.add(report) }
        })
        val space = device.createSpace()
        // The space's creator holds the top rank.
        assertEquals(255.toUByte(), space.myRank())
        val members = space.members()
        assertEquals(1, members.size)
        assertEquals("administer", members[0].level)
        assertEquals(255.toUByte(), members[0].rank)
        assertTrue(space.recoveryMembers().isEmpty())
        val before = space.checkpoints()
        assertNull(before.inEffect)
        assertTrue(before.pending.isEmpty())
        // No administrator announced a feature this build lacks.
        assertEquals(UpdateState("none", emptyList(), emptyList()), space.updateState())
        // Its creator writes at once.
        assertEquals(WriteState.Ready, space.writeState())
        assertTrue(space.isWriteReady())

        // Alone in the space, its administrator votes by the checkpoint itself.
        val checkpoint = space.proposeCheckpoint()
        assertEquals(checkpoint, space.checkpoints().following)
        assertTrue(space.lateChanges().isEmpty())
        // A device states its features with its first unit in a space: a
        // checkpoint is none, so it states nothing yet.
        assertEquals(listOf(DeviceFeatures(device.id(), "administer", null, emptyList())), space.deviceFeatures())

        // A device of no person has no device list to checkpoint.
        val list = device.listCheckpoints()
        assertNull(list.inEffect)
        assertTrue(list.pending.isEmpty())
        assertFailsWith<FrasilException> { device.proposeListCheckpoint() }

        // The checkpoint was its first write after the genesis, so its
        // key-set statement went first: a device's own statement conflicts
        // with nothing.
        assertTrue(keySets.isEmpty())
        assertTrue(device.keySetConflicts(device.id()).isEmpty())

        following.cancel()
        keySetReports.cancel()
        device.shutdown()
        device.close()
    }

    @Test fun aConnectionThatNeverOpenedReportsNothing() = runBlocking {
        val device = Device.openInMemory(ByteArray(32) { 9 })
        val reports = CopyOnWriteArrayList<PeerConnectionReport>()
        val following = device.peerConnectionReports(object : PeerConnectionListener {
            override fun reported(report: PeerConnectionReport) { reports.add(report) }
        })
        // Nothing listens on port 1 of the loopback host: the first
        // connect fails, and a connection that never opened has nothing to
        // report.
        assertFailsWith<FrasilException> { device.connect("https://127.0.0.1:1") }
        delay(100)
        assertTrue(reports.isEmpty())
        following.cancel()
        device.shutdown()
        device.close()
    }

    @Test fun aPeerThatAnswersAndRefusesIsRefusedWithItsStatus() = runBlocking {
        // A server on the loopback host that answers the handshake 401, and
        // one that answers 503, which is a failure of its own, not a refusal.
        val refusing = answering(401)
        val failing = answering(503)
        val device = Device.openInMemory(ByteArray(32) { 12 })
        try {
            val refused = assertFailsWith<FrasilException.Refused> {
                device.connect("http://127.0.0.1:${refusing.address.port}")
            }
            assertEquals(401.toUShort(), refused.status)
            assertNull(refused.code)
            assertFailsWith<FrasilException.Failed> {
                device.connect("http://127.0.0.1:${failing.address.port}")
            }
        } finally {
            refusing.stop(0)
            failing.stop(0)
            device.shutdown()
            device.close()
        }
        Unit
    }

    private fun answering(status: Int): com.sun.net.httpserver.HttpServer {
        val server =
            com.sun.net.httpserver.HttpServer.create(java.net.InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/") { exchange ->
            exchange.sendResponseHeaders(status, -1)
            exchange.close()
        }
        server.start()
        return server
    }

    @Test fun connectingWhenReachableReturnsAtOnceAndReportsRetrying() = runBlocking {
        val device = Device.openInMemory(ByteArray(32) { 10 })
        val reports = CopyOnWriteArrayList<PeerConnectionReport>()
        val following = device.peerConnectionReports(object : PeerConnectionListener {
            override fun reported(report: PeerConnectionReport) { reports.add(report) }
        })
        // Nothing listens on port 1 of the loopback host: the call returns
        // anyway, and the connection dials by itself, not carrying yet.
        device.connectWhenReachable("https://127.0.0.1:1")
        withTimeout(10_000) { while (reports.isEmpty()) delay(50) }
        assertEquals(PeerConnectionReport.Retrying("https://127.0.0.1:1", null), reports[0])
        // Only a URL the device may not use fails.
        assertFailsWith<FrasilException> { device.connectWhenReachable("http://peer.example") }
        following.cancel()
        device.shutdown()
        device.close()
    }

    @Test fun aSpaceWithNoPeerIsNotYetCaughtUp() = runBlocking {
        val device = Device.openInMemory(ByteArray(32) { 10 })
        val space = device.createSpace()
        val status = space.syncStatus()
        assertEquals(SyncState.NOT_YET, status.state)
        assertTrue(status.sources.isEmpty())
        assertNull(status.caughtUpAt)
        assertFalse(status.paused)
        assertFalse(space.isCaughtUp())
        // No peer: the wait times out.
        assertFailsWith<FrasilException> { space.waitCaughtUp(100uL) }
        val heard = CopyOnWriteArrayList<SyncStatus>()
        val following = space.observeSync(object : SyncListener {
            override fun status(status: SyncStatus) { heard.add(status) }
            override fun failed(message: String) {}
        })
        assertEquals(SyncState.NOT_YET, heard.until { true }.state)
        space.pauseSync()
        assertEquals(SyncState.NOT_YET, heard.until { it.paused }.state)
        following.cancel()
        device.shutdown()
        device.close()
    }

    @Test fun aForgottenSpaceIsListedUntilTheBlockIsLifted() = runBlocking {
        val device = Device.openInMemory(ByteArray(32) { 4 }, DeviceOptions(blobCache = 1uL shl 20))
        val space = device.createSpace()
        assertTrue(device.forgottenSpaces().isEmpty())
        // The roster still grants the device, its founder: the space goes
        // on the forgotten list.
        space.forget()
        assertTrue(device.spaces().isEmpty())
        assertEquals(listOf(space.id()), device.forgottenSpaces())
        assertTrue(device.unblockForgotten(space.id()))
        assertTrue(device.forgottenSpaces().isEmpty())
        assertFalse(device.unblockForgotten(space.id()))
        device.shutdown()
    }

    @Test fun aDeviceThatHoldsWelcomesAnswersForWhatItHolds() = runBlocking {
        val device = Device.openInMemory(
            ByteArray(32) { 5 },
            DeviceOptions(welcomePolicy = WelcomePolicy.HOLD_UNREQUESTED),
        )
        val held = CopyOnWriteArrayList<HeldWelcome>()
        val reports = device.welcomeReports(object : WelcomeListener {
            override fun held(welcome: HeldWelcome) { held.add(welcome) }
            override fun welcomed(space: String) {}
            override fun declineConfirmed(space: String) {}
            override fun declineUnconfirmed(space: String) {}
            override fun declinedElsewhere(space: String) {}
        })
        assertTrue(device.heldWelcomes().isEmpty())
        // A space of its own is never held.
        val space = device.createSpace()
        assertEquals(listOf(space.id()), device.spaces())
        // Nothing held: answering fails, and expecting a space accepts nothing.
        val other = "ab".repeat(32)
        assertFailsWith<FrasilException> { device.acceptWelcome(other) }
        assertFailsWith<FrasilException> { device.ignoreWelcome(other) }
        assertFailsWith<FrasilException> { device.declineWelcome(other) }
        assertTrue(device.declines().isEmpty())
        assertFalse(device.expectSpace(other))
        assertTrue(held.isEmpty())
        reports.cancel()
        device.shutdown()
    }

    @Test fun aWrongUnlockKeyIsAnError() = runBlocking {
        assertFailsWith<FrasilException> { Device.openInMemory(ByteArray(0)) }
        Unit
    }

    @Test fun anUnhostedSpaceKeepsItsMark() = runBlocking {
        val device = Device.openInMemory(ByteArray(32) { 2 }, DeviceOptions())
        val unhosted = device.createUnhostedSpace()
        assertTrue(unhosted.isUnhosted())
        assertFalse(device.createSpace().isUnhosted())
        assertTrue(device.createUnhostedSpaceOfKind("takes").isUnhosted())
        // Its blobs are kept until the application drops them, which it may.
        val blobs = unhosted.createBlobs()
        val blob = blobs.put("take.wav", "take".toByteArray())
        assertEquals(BlobState.KEPT, blobs.local(blob).state)
        blobs.dropLocal(blob)
    }
}
