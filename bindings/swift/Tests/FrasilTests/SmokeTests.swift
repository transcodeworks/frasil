import Foundation
import Network
import Testing
@testable import Frasil

/// Collects what a listener hears, for a test to wait on.
private final class Heard<T: Sendable>: @unchecked Sendable {
    private let lock = NSLock()
    private var values: [T] = []

    func add(_ value: T) {
        lock.lock()
        values.append(value)
        lock.unlock()
    }

    func all() -> [T] {
        lock.lock()
        defer { lock.unlock() }
        return values
    }

    /// Waits up to ten seconds until a value passes `check`.
    func until(_ check: (T) -> Bool) async throws -> T {
        for _ in 0..<200 {
            if let found = all().first(where: check) { return found }
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        Issue.record("nothing heard in time: \(all())")
        throw CancellationError()
    }
}

private final class Durable: DurableListener, @unchecked Sendable {
    let heard = Heard<Bool>()
    func durable(durable: Bool) { heard.add(durable) }
    func failed(message: String) {}
}

private final class Statuses: BlobStatusListener, @unchecked Sendable {
    let heard = Heard<BlobStatus>()
    func status(status: BlobStatus) { heard.add(status) }
    func failed(message: String) {}
}

private final class Arrived: ArrivalListener, @unchecked Sendable {
    let heard = Heard<Arrival>()
    func arrived(arrival: Arrival) { heard.add(arrival) }
}

private final class Checkpoints: CheckpointListener, @unchecked Sendable {
    let heard = Heard<CheckpointReport>()
    func reported(report: CheckpointReport) { heard.add(report) }
}

private final class KeySets: KeySetListener, @unchecked Sendable {
    let heard = Heard<KeySetReport>()
    func reported(report: KeySetReport) { heard.add(report) }
}

private final class Syncs: SyncListener, @unchecked Sendable {
    let heard = Heard<SyncStatus>()
    func status(status: SyncStatus) { heard.add(status) }
    func failed(message: String) {}
}

private final class Connections: PeerConnectionListener, @unchecked Sendable {
    let heard = Heard<PeerConnectionReport>()
    func reported(report: PeerConnectionReport) { heard.add(report) }
}

@Test func aDeviceHoldsASpaceAndItsBlobs() async throws {
    let device = try await Device.openInMemory(
        unlockKey: Data(repeating: 1, count: 32), options: DeviceOptions(blobCache: 1 << 20))
    let arrived = Arrived()
    let arrivals = await device.arrivals(listener: arrived)
    let space = try await device.createSpace()
    #expect(await device.spaces() == [space.id()])
    _ = try await arrived.heard.until { $0 == .space(space: space.id()) }

    // No peer: the space has something unsent.
    let durable = Durable()
    let following = space.observeDurable(listener: durable)
    #expect(try await durable.heard.until { _ in true } == false)
    #expect(await space.isDurable() == false)

    let blobs = try space.createBlobs()
    let bytes = Data("hello from Swift".utf8)
    let blob = try await blobs.put(name: "hello.txt", bytes: bytes)
    #expect(try await blobs.get(id: blob) == bytes)
    #expect(try await blobs.status(id: blob) == .readable)
    let file = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try bytes.write(to: file)
    let fromFile = try await blobs.putFile(name: "file.txt", path: file.path, listener: nil)
    #expect(try await blobs.get(id: fromFile) == bytes)
    try FileManager.default.removeItem(at: file)
    let statuses = Statuses()
    let watching = try blobs.observeStatus(id: blob, listener: statuses)
    #expect(try await statuses.heard.until { _ in true } == .readable)
    let hash = try #require(try await blobs.contentHash(id: blob))
    #expect(hash.count == 32)
    #expect(try await blobs.getRange(id: blob, offset: 6, length: 4) == Data("from".utf8))
    let path = FileManager.default.temporaryDirectory
        .appendingPathComponent("frasil-get-to-file-\(UUID().uuidString)")
    try await blobs.getToFile(id: blob, path: path.path, listener: nil)
    #expect(try Data(contentsOf: path) == bytes)
    try? FileManager.default.removeItem(at: path)
    _ = try await arrived.heard.until { $0 == .stream(space: space.id(), stream: blobs.id()) }

    // A blob this device put, in a space with no peer: kept, outside the
    // cache's budget, and its change waits for an acknowledgement.
    let local = try await blobs.local(id: blob)
    #expect(local.state == .kept && local.size == UInt64(bytes.count) && local.bytes > local.size)
    let usage = await device.blobCacheUsage()
    #expect(usage.budget == 1 << 20 && usage.cached == 0 && usage.kept >= local.bytes)
    #expect(try await blobs.isDurable(id: blob) == false)
    #expect(try await blobs.pending().sorted() == [blob, fromFile].sorted())
    try await blobs.keep(id: blob, listener: nil)
    #expect(try await blobs.get(id: blob, read: ReadOptions(local: true)) == bytes)

    // A reader over it reads any range, and every check has run on a blob
    // that is whole here.
    let reader = try await blobs.openReader(id: blob)
    #expect(try await reader.fetchSize() == UInt64(bytes.count))
    #expect(try await reader.readAt(offset: 6, length: 4) == Data("from".utf8))
    #expect(try await reader.readAt(offset: 11, length: 100) == Data("Swift".utf8))
    #expect(try await reader.readAt(offset: 100, length: 1).isEmpty)
    #expect(reader.size() == UInt64(bytes.count))
    #expect(reader.readAhead() == 8)
    reader.setReadAhead(chunks: 1000)
    #expect(reader.readAhead() == 64)
    #expect(reader.windowBytes() == 0)
    try await reader.end()

    // Dropped, with nothing connected that could send it again: missing.
    try await blobs.dropLocal(id: blob)
    #expect(try await blobs.local(id: blob) == BlobLocal(state: .absent, bytes: 0, size: local.size))
    #expect(try await blobs.status(id: blob) == .missing)
    #expect(try await blobs.get(id: blob) == nil)

    space.pauseSync()
    #expect(space.isSyncPaused())
    try device.resumeSync(spaces: [space.id()])
    #expect(!space.isSyncPaused())

    for subscription in [arrivals, following, watching] { subscription.cancel() }
    try await device.shutdown()
}

@Test func anAdministratorProposesACheckpointAndFollowsIt() async throws {
    let device = try await Device.openInMemory(unlockKey: Data(repeating: 2, count: 32))
    device.setCheckpointPolicy(policy: CheckpointPolicy(propose: false))
    #expect(
        device.checkpointPolicy()
            == CheckpointPolicy(propose: false, forget: false, rosterEvents: 1024, frameBytes: 4_194_304)
    )
    let reports = Checkpoints()
    let following = device.checkpointReports(listener: reports)
    let keySets = KeySets()
    let keySetReports = device.keySetReports(listener: keySets)
    let space = try await device.createSpace()
    // The space's creator holds the top rank.
    #expect(try await space.myRank() == 255)
    let members = try await space.members()
    #expect(members.count == 1)
    #expect(members.first?.level == "administer")
    #expect(members.first?.rank == 255)
    #expect(try await space.recoveryMembers().isEmpty)
    let before = try await space.checkpoints()
    #expect(before.inEffect == nil)
    #expect(before.pending.isEmpty)
    // No administrator announced a feature this build lacks.
    #expect(try await space.updateState() == UpdateState(need: "none", missing: [], askedBy: []))
    // Its creator writes at once.
    #expect(try await space.writeState() == .ready)
    #expect(await space.isWriteReady())

    // Alone in the space, its administrator votes by the checkpoint itself.
    let checkpoint = try await space.proposeCheckpoint()
    #expect(try await space.checkpoints().following == checkpoint)
    #expect(try await space.lateChanges().isEmpty)
    // A device states its features with its first unit in a space: a
    // checkpoint is none, so it states nothing yet.
    #expect(
        try await space.deviceFeatures()
            == [DeviceFeatures(device: device.id(), level: "administer", stated: nil, missing: [])])

    // A device of no person has no device list to checkpoint.
    let list = await device.listCheckpoints()
    #expect(list.inEffect == nil && list.pending.isEmpty)
    await #expect(throws: FrasilError.self) {
        _ = try await device.proposeListCheckpoint()
    }

    // The checkpoint was its first write after the genesis, so its key-set
    // statement went first: a device's own statement conflicts with nothing.
    #expect(keySets.heard.all().isEmpty)
    #expect(try await device.keySetConflicts(member: device.id()).isEmpty)

    following.cancel()
    keySetReports.cancel()
    try await device.shutdown()
}

@Test func aConnectionThatNeverOpenedReportsNothing() async throws {
    let device = try await Device.openInMemory(unlockKey: Data(repeating: 9, count: 32))
    let connections = Connections()
    let reports = device.peerConnectionReports(listener: connections)
    // Nothing listens on port 1 of the loopback host: the first connect
    // fails, and a connection that never opened has nothing to report.
    await #expect(throws: FrasilError.self) {
        try await device.connect(url: "https://127.0.0.1:1")
    }
    try await Task.sleep(nanoseconds: 100_000_000)
    #expect(connections.heard.all().isEmpty)
    reports.cancel()
    try await device.shutdown()
}

/// A server on the loopback host that answers every request with `status`
/// and no upgrade, and its port.
private func answering(_ status: String) async throws -> (NWListener, UInt16) {
    let parameters = NWParameters.tcp
    parameters.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)
    let listener = try NWListener(using: parameters)
    listener.newConnectionHandler = { connection in
        connection.start(queue: .global())
        connection.receive(minimumIncompleteLength: 1, maximumLength: 4096) { _, _, _, _ in
            let answer = "HTTP/1.1 \(status)\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            connection.send(
                content: Data(answer.utf8),
                completion: .contentProcessed { _ in connection.cancel() })
        }
    }
    listener.start(queue: .global())
    for _ in 0..<200 {
        if let port = listener.port?.rawValue, port != 0 { return (listener, port) }
        try await Task.sleep(nanoseconds: 50_000_000)
    }
    throw CancellationError()
}

@Test func aPeerThatAnswersAndRefusesIsRefusedWithItsStatus() async throws {
    let (refusing, refusingPort) = try await answering("401 Unauthorized")
    let (failing, failingPort) = try await answering("503 Service Unavailable")
    defer {
        refusing.cancel()
        failing.cancel()
    }
    let device = try await Device.openInMemory(unlockKey: Data(repeating: 12, count: 32))
    do {
        try await device.connect(url: "http://127.0.0.1:\(refusingPort)")
        Issue.record("a refused handshake connected")
    } catch let FrasilError.Refused(_, status, code) {
        #expect(status == 401)
        #expect(code == nil)
    }
    // A server that answers 503 failed; it did not refuse.
    do {
        try await device.connect(url: "http://127.0.0.1:\(failingPort)")
        Issue.record("a failing server connected")
    } catch FrasilError.Failed(_) {
    }
    try await device.shutdown()
}

@Test func connectingWhenReachableReturnsAtOnceAndReportsRetrying() async throws {
    let device = try await Device.openInMemory(unlockKey: Data(repeating: 10, count: 32))
    let connections = Connections()
    let reports = device.peerConnectionReports(listener: connections)
    // Nothing listens on port 1 of the loopback host: the call returns
    // anyway, and the connection dials by itself, not carrying yet.
    try await device.connectWhenReachable(url: "https://127.0.0.1:1")
    let retrying = try await connections.heard.until { _ in true }
    #expect(retrying == .retrying(peer: "https://127.0.0.1:1", lost: nil))
    // Only a URL the device may not use fails.
    await #expect(throws: FrasilError.self) {
        try await device.connectWhenReachable(url: "http://peer.example")
    }
    reports.cancel()
    try await device.shutdown()
}

@Test func aSpaceWithNoPeerIsNotYetCaughtUp() async throws {
    let device = try await Device.openInMemory(unlockKey: Data(repeating: 10, count: 32))
    let space = try await device.createSpace()
    let status = await space.syncStatus()
    #expect(status.state == .notYet)
    #expect(status.sources.isEmpty && status.caughtUpAt == nil && !status.paused)
    #expect(await space.isCaughtUp() == false)
    // No peer: the wait times out.
    await #expect(throws: FrasilError.self) {
        try await space.waitCaughtUp(withinMs: 100)
    }
    let syncs = Syncs()
    let following = space.observeSync(listener: syncs)
    #expect(try await syncs.heard.until { _ in true }.state == .notYet)
    space.pauseSync()
    #expect(try await syncs.heard.until { $0.paused }.state == .notYet)
    following.cancel()
    try await device.shutdown()
}

@Test func aForgottenSpaceIsListedUntilTheBlockIsLifted() async throws {
    let device = try await Device.openInMemory(
        unlockKey: Data(repeating: 4, count: 32), options: DeviceOptions(blobCache: 1 << 20))
    let space = try await device.createSpace()
    #expect(await device.forgottenSpaces().isEmpty)
    // The roster still grants the device, its founder: the space goes on
    // the forgotten list.
    try await space.forget()
    #expect(await device.spaces().isEmpty)
    #expect(await device.forgottenSpaces() == [space.id()])
    #expect(try await device.unblockForgotten(id: space.id()))
    #expect(await device.forgottenSpaces().isEmpty)
    #expect(try await device.unblockForgotten(id: space.id()) == false)
    try await device.shutdown()
}

private final class Welcomes: WelcomeListener, @unchecked Sendable {
    let held = Heard<HeldWelcome>()
    let welcomed = Heard<String>()
    func held(welcome: HeldWelcome) { held.add(welcome) }
    func welcomed(space: String) { welcomed.add(space) }
    func declineConfirmed(space: String) {}
    func declineUnconfirmed(space: String) {}
    func declinedElsewhere(space: String) {}
}

@Test func aDeviceThatHoldsWelcomesAnswersForWhatItHolds() async throws {
    let device = try await Device.openInMemory(
        unlockKey: Data(repeating: 5, count: 32),
        options: DeviceOptions(welcomePolicy: .holdUnrequested))
    let welcomes = Welcomes()
    let reports = device.welcomeReports(listener: welcomes)
    #expect(await device.heldWelcomes().isEmpty)
    // A space of its own is never held.
    let space = try await device.createSpace()
    #expect(await device.spaces() == [space.id()])
    // Nothing held: answering fails, and expecting a space accepts nothing.
    let other = String(repeating: "ab", count: 32)
    await #expect(throws: FrasilError.self) {
        _ = try await device.acceptWelcome(id: other)
    }
    await #expect(throws: FrasilError.self) {
        try await device.ignoreWelcome(id: other)
    }
    await #expect(throws: FrasilError.self) {
        try await device.declineWelcome(id: other)
    }
    #expect(await device.declines().isEmpty)
    #expect(try await device.expectSpace(id: other) == false)
    #expect(welcomes.held.all().isEmpty)
    reports.cancel()
    try await device.shutdown()
}

@Test func aWrongUnlockKeyIsAnError() async throws {
    await #expect(throws: FrasilError.self) {
        _ = try await Device.openInMemory(unlockKey: Data())
    }
}

@Test func anUnhostedSpaceKeepsItsMark() async throws {
    let device = try await Device.openInMemory(
        unlockKey: Data(repeating: 2, count: 32), options: DeviceOptions())
    let unhosted = try await device.createUnhostedSpace()
    #expect(await unhosted.isUnhosted())
    let hosted = try await device.createSpace()
    #expect(await hosted.isUnhosted() == false)
    let kinded = try await device.createUnhostedSpaceOfKind(kind: "takes")
    #expect(await kinded.isUnhosted())
    // Its blobs are kept until the application drops them, which it may.
    let blobs = try unhosted.createBlobs()
    let blob = try await blobs.put(name: "take.wav", bytes: Data("take".utf8))
    #expect(try await blobs.local(id: blob).state == .kept)
    try await blobs.dropLocal(id: blob)
}
