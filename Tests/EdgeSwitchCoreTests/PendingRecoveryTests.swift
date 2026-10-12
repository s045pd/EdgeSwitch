import XCTest
import Foundation
@testable import EdgeSwitchCore

final class PendingRecoveryTests: XCTestCase {
    private func fixture() throws -> URL {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("EdgeSwitch-pending-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try Data("127.0.0.1 localhost\n# external original\n".utf8).write(to: root.appendingPathComponent("hosts"))
        return root
    }
    private func retirement(_ state: ManagedState, id: UUID = UUID()) -> PendingRetirementRequest {
        PendingRetirementRequest(request: ChangeRequest(id: id, expectedDigest: state.digest,
            mappings: [HostMapping(hostname: "example.com", ipv4: "1.1.1.1")]), beforeManagedDigest: state.managedDigest)
    }
    private func journals(_ root: URL) throws -> [URL] {
        try FileManager.default.contentsOfDirectory(at: root.appendingPathComponent("state/requests"), includingPropertiesForKeys: nil).filter { $0.pathExtension == "json" }
    }
    private func journal(_ root: URL, _ id: UUID) -> URL { root.appendingPathComponent("state/requests/" + id.uuidString + ".json") }
    private func assertRetiredApplyRejected(_ engine: HostsTransactionEngine, _ request: ChangeRequest,
                                           file: StaticString = #filePath, line: UInt = #line) async {
        do { _ = try await engine.apply(request); XCTFail("Late retired apply was accepted", file: file, line: line) }
        catch { guard case EdgeSwitchError.conflict(let reason) = error, reason.contains("退役") else { XCTFail("Expected explicit retired ID rejection, got \(error)", file: file, line: line); return } }
    }
    func testCrashBeforeXPCPersistsTombstoneAndBlocksLateApply() async throws {
        let root = try fixture(); defer { try? FileManager.default.removeItem(at: root) }
        let engine = try HostsTransactionEngine(isolatedTestDirectory: root), before = try await engine.readState()
        let r = retirement(before), original = try Data(contentsOf: root.appendingPathComponent("hosts"))
        let resolution = try await engine.retireUncommitted(r)
        XCTAssertTrue(resolution.retired); XCTAssertNil(resolution.receipt); XCTAssertEqual(resolution.state, before)
        guard FileManager.default.fileExists(atPath: journal(root, r.request.id).path) else { XCTFail("Durable retirement tombstone is missing"); return }
        let entry = try JSONSerialization.jsonObject(with: Data(contentsOf: journal(root, r.request.id))) as? [String: Any]
        XCTAssertEqual(entry?["retired"] as? Bool, true)
        await assertRetiredApplyRejected(engine, r.request)
        XCTAssertEqual(try Data(contentsOf: root.appendingPathComponent("hosts")), original)
        let backups = try FileManager.default.contentsOfDirectory(atPath: root.appendingPathComponent("state/backups").path)
        XCTAssertTrue(backups.isEmpty)
    }
    func testMissingIntentAllowsOnlyOutsideManagedChangesWithoutTouchingHosts() async throws {
        let root = try fixture(); defer { try? FileManager.default.removeItem(at: root) }
        let engine = try HostsTransactionEngine(isolatedTestDirectory: root), before = try await engine.readState(), r = retirement(before)
        var outside = try Data(contentsOf: root.appendingPathComponent("hosts")); outside.append(Data("# external appended after local intent\n".utf8))
        try outside.write(to: root.appendingPathComponent("hosts"))
        let resolution = try await engine.retireUncommitted(r)
        XCTAssertTrue(resolution.retired); XCTAssertNil(resolution.receipt)
        XCTAssertEqual(resolution.state.managedDigest, before.managedDigest); XCTAssertNotEqual(resolution.state.digest, before.digest)
        await assertRetiredApplyRejected(engine, r.request)
        XCTAssertEqual(try Data(contentsOf: root.appendingPathComponent("hosts")), outside)
    }
    func testPreSwapFaultIntentCanBeRetiredAndRestartsStillRejectIt() async throws {
        let root = try fixture(); defer { try? FileManager.default.removeItem(at: root) }
        let engine = try HostsTransactionEngine(isolatedTestDirectory: root, fault: { if $0 == .beforeFinalCheck { throw EdgeSwitchError.io("pre-swap fixture failure") } })
        let before = try await engine.readState(), r = retirement(before)
        do { _ = try await engine.apply(r.request); XCTFail("Fault ignored") } catch {}
        // Legacy intent without a retired key must remain decodable.
        var legacy = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: journal(root, r.request.id))) as? [String: Any])
        legacy.removeValue(forKey: "retired"); try JSONSerialization.data(withJSONObject: legacy).write(to: journal(root, r.request.id))
        let resolution = try await engine.retireUncommitted(r)
        XCTAssertTrue(resolution.retired); XCTAssertNil(resolution.receipt)
        let restarted = try HostsTransactionEngine(isolatedTestDirectory: root)
        await assertRetiredApplyRejected(restarted, r.request)
        let lookup = try await restarted.status(requestID: r.request.id); XCTAssertNil(lookup)
        let repeated = try await restarted.retireUncommitted(r); XCTAssertTrue(repeated.retired); XCTAssertNil(repeated.receipt)
    }
    func testTombstoneIdempotencyReturnsFreshStateAfterLaterOwnedChanges() async throws {
        let root = try fixture(); defer { try? FileManager.default.removeItem(at: root) }
        let engine = try HostsTransactionEngine(isolatedTestDirectory: root), r = retirement(try await engine.readState())
        _ = try await engine.retireUncommitted(r)
        let later = try await engine.apply(ChangeRequest(expectedDigest: try await engine.readState().digest,
            mappings: [HostMapping(hostname: "other.example", ipv4: "8.8.8.8")]))
        let resolution = try await engine.retireUncommitted(r)
        XCTAssertTrue(resolution.retired); XCTAssertEqual(resolution.state, later.state); XCTAssertNil(resolution.receipt)
        await assertRetiredApplyRejected(engine, r.request)
    }
    func testCommittedRequestReturnsOriginalReceiptAndFreshStateWithoutRetiring() async throws {
        let root = try fixture(); defer { try? FileManager.default.removeItem(at: root) }
        let engine = try HostsTransactionEngine(isolatedTestDirectory: root), r = retirement(try await engine.readState())
        let committed = try await engine.apply(r.request)
        let later = try await engine.apply(ChangeRequest(expectedDigest: committed.state.digest,
            mappings: [HostMapping(hostname: "other.example", ipv4: "8.8.8.8")]))
        let resolution = try await engine.retireUncommitted(r)
        XCTAssertFalse(resolution.retired); XCTAssertEqual(resolution.receipt, committed); XCTAssertEqual(resolution.state, later.state)
        let replay = try await engine.apply(r.request); XCTAssertEqual(replay, committed)
    }
    func testSwapWithoutReceiptIsRecoveredAsCommittedNotRetired() async throws {
        let root = try fixture(); defer { try? FileManager.default.removeItem(at: root) }
        let engine = try HostsTransactionEngine(isolatedTestDirectory: root, fault: { if $0 == .afterSwap { throw EdgeSwitchError.io("post-swap reply failure") } })
        let r = retirement(try await engine.readState())
        do { _ = try await engine.apply(r.request); XCTFail("Fault ignored") } catch {}
        let restarted = try HostsTransactionEngine(isolatedTestDirectory: root)
        let resolution = try await restarted.retireUncommitted(r)
        XCTAssertFalse(resolution.retired); XCTAssertEqual(resolution.receipt?.id, r.request.id)
        XCTAssertEqual(resolution.receipt?.readbackVerified, true); XCTAssertEqual(resolution.state.mappings, r.request.mappings)
    }
    func testChangedOwnedBlockWithoutOriginalIntentCannotBeRetired() async throws {
        let root = try fixture(); defer { try? FileManager.default.removeItem(at: root) }
        let engine = try HostsTransactionEngine(isolatedTestDirectory: root), r = retirement(try await engine.readState())
        let later = try await engine.apply(ChangeRequest(expectedDigest: r.request.expectedDigest,
            mappings: [HostMapping(hostname: "other.example", ipv4: "8.8.8.8")]))
        do { _ = try await engine.retireUncommitted(r); XCTFail("Changed owned block was retired") } catch {}
        XCTAssertFalse(FileManager.default.fileExists(atPath: journal(root, r.request.id).path))
        let state = try await engine.readState(); XCTAssertEqual(state, later.state)
    }
    func testExistingPrecommitIntentWithExternalChangeMustRemainUncertain() async throws {
        let root = try fixture(); defer { try? FileManager.default.removeItem(at: root) }
        let engine = try HostsTransactionEngine(isolatedTestDirectory: root, fault: { if $0 == .beforeFinalCheck { throw EdgeSwitchError.io("pre-swap failure") } })
        let r = retirement(try await engine.readState())
        do { _ = try await engine.apply(r.request) } catch {}
        var changed = try Data(contentsOf: root.appendingPathComponent("hosts")); changed.append(Data("# external change after helper intent\n".utf8))
        try changed.write(to: root.appendingPathComponent("hosts"))
        let logBefore = try Data(contentsOf: journal(root, r.request.id))
        do { _ = try await engine.retireUncommitted(r); XCTFail("Existing uncertain precommit was retired") }
        catch { guard case EdgeSwitchError.uncertain = error else { XCTFail("Must keep unresolved external change: \(error)"); return } }
        XCTAssertEqual(try Data(contentsOf: journal(root, r.request.id)), logBefore)
        XCTAssertEqual(try Data(contentsOf: root.appendingPathComponent("hosts")), changed)
    }
    func testSwapEvidenceBlocksRetirementAfterExternalRestoreToBefore() async throws {
        for stage in [TransactionStage.immediatelyAfterSwap, .afterSwap] {
            let root = try fixture(); defer { try? FileManager.default.removeItem(at: root) }
            let engine = try HostsTransactionEngine(isolatedTestDirectory: root, fault: { if $0 == stage { throw EdgeSwitchError.io("crash after exchange") } })
            let r = retirement(try await engine.readState()), original = try Data(contentsOf: root.appendingPathComponent("hosts"))
            do { _ = try await engine.apply(r.request) } catch {}
            try original.write(to: root.appendingPathComponent("hosts"), options: .atomic)
            let beforeLog = try Data(contentsOf: journal(root, r.request.id))
            let restarted = try HostsTransactionEngine(isolatedTestDirectory: root)
            do { _ = try await restarted.retireUncommitted(r); XCTFail("Exchanged intent was falsely retired after restoring before bytes") }
            catch { guard case EdgeSwitchError.uncertain = error else { XCTFail("Swap evidence must stay unresolved: \(error)"); continue } }
            XCTAssertEqual(try Data(contentsOf: journal(root, r.request.id)), beforeLog)
            XCTAssertEqual(try Data(contentsOf: root.appendingPathComponent("hosts")), original)
        }
    }
    func testSameIDRejectsDifferentPayloadAndBeforeManagedDigest() async throws {
        let root = try fixture(); defer { try? FileManager.default.removeItem(at: root) }
        let engine = try HostsTransactionEngine(isolatedTestDirectory: root), r = retirement(try await engine.readState())
        _ = try await engine.retireUncommitted(r)
        var wrong = r; wrong.request.mappings[0].ipv4 = "8.8.8.8"
        do { _ = try await engine.retireUncommitted(wrong); XCTFail("Retired ID accepted different payload") } catch {}
        do { _ = try await engine.apply(wrong.request); XCTFail("Retired ID accepted changed apply") } catch {}
        wrong = r; wrong.beforeManagedDigest = String(repeating: "a", count: 64)
        do { _ = try await engine.retireUncommitted(wrong); XCTFail("Retired ID accepted different before digest") } catch {}
    }
    func testRetiredIDsDoNotUseUnresolvedAdmissionAndSurviveReceiptPruning() async throws {
        let root = try fixture(); defer { try? FileManager.default.removeItem(at: root) }
        let engine = try HostsTransactionEngine(isolatedTestDirectory: root), before = try await engine.readState()
        var retired: [ChangeRequest] = []
        for _ in 0..<12 { let r = retirement(before); let resolution = try await engine.retireUncommitted(r); XCTAssertTrue(resolution.retired); retired.append(r.request) }
        for _ in 0..<105 { _ = try await engine.apply(ChangeRequest(expectedDigest: before.digest, mappings: [])) }
        let names = try journals(root)
        XCTAssertEqual(names.count, 112)
        for request in retired {
            XCTAssertTrue(FileManager.default.fileExists(atPath: journal(root, request.id).path))
            await assertRetiredApplyRejected(engine, request)
        }
    }
    func testFixed256RetirementCapKeepsExistingTombstonesAndRejectsNewOne() async throws {
        let root = try fixture(); defer { try? FileManager.default.removeItem(at: root) }
        let engine = try HostsTransactionEngine(isolatedTestDirectory: root), before = try await engine.readState()
        let first = retirement(before); _ = try await engine.retireUncommitted(first)
        for _ in 1..<256 { _ = try await engine.retireUncommitted(retirement(before)) }
        let excess = retirement(before)
        do { _ = try await engine.retireUncommitted(excess); XCTFail("Retirement cap silently evicted an earlier ID") }
        catch { guard case EdgeSwitchError.unavailable(let message) = error, message.contains("256") else { XCTFail("Expected clear finite-retention rejection: \(error)"); return } }
        XCTAssertEqual(try journals(root).count, 256)
        let repeated = try await engine.retireUncommitted(first); XCTAssertTrue(repeated.retired)
        let restarted = try HostsTransactionEngine(isolatedTestDirectory: root)
        await assertRetiredApplyRejected(restarted, first.request)
        XCTAssertFalse(FileManager.default.fileExists(atPath: journal(root, excess.request.id).path))
    }
    func testWireAndEngineRevalidateRetirementTypesVersionLengthDigestsAndMappings() async throws {
        let root = try fixture(); defer { try? FileManager.default.removeItem(at: root) }
        let engine = try HostsTransactionEngine(isolatedTestDirectory: root), r = retirement(try await engine.readState())
        let bytes = try JSONEncoder().encode(r), decoded = try HelperWire.decodeRetirementRequest(bytes)
        XCTAssertEqual(decoded.request, r.request); XCTAssertEqual(decoded.beforeManagedDigest, r.beforeManagedDigest)
        var invalid: [PendingRetirementRequest] = []
        var bad = r; bad.request.version = 2; invalid.append(bad)
        bad = r; bad.request.expectedDigest = "invalid"; invalid.append(bad)
        for digest in ["", String(repeating: "a", count: 63), String(repeating: "A", count: 64), String(repeating: "g", count: 64)] {
            bad = r; bad.beforeManagedDigest = digest; invalid.append(bad)
        }
        bad = r; bad.request.mappings[0].hostname = "example.com\nmalicious"; invalid.append(bad)
        bad = r; bad.request.mappings.append(bad.request.mappings[0]); invalid.append(bad)
        for bad in invalid {
            XCTAssertThrowsError(try HelperWire.decodeRetirementRequest(JSONEncoder().encode(bad)))
            do { _ = try await engine.retireUncommitted(bad); XCTFail("Engine accepted invalid retirement") } catch {}
        }
        var oversized = bytes; oversized.append(Data(repeating: 32, count: 65_537))
        XCTAssertThrowsError(try HelperWire.decodeRetirementRequest(oversized))
        XCTAssertTrue(try journals(root).isEmpty)
    }
    func testCoordinatorUsesRetirementOperationRatherThanBeforeStateHeuristic() async throws {
        let root = try fixture(); defer { try? FileManager.default.removeItem(at: root) }
        let engine = try HostsTransactionEngine(isolatedTestDirectory: root), coordinator = OverrideCoordinator(helper: engine)
        let r = retirement(try await engine.readState())
        let resolution = try await coordinator.retirePending(r)
        XCTAssertTrue(resolution.retired); XCTAssertNil(resolution.receipt)
        await assertRetiredApplyRejected(engine, r.request)
    }
    func testQueuedApplyOnSecondEngineWaitsForDurableRetirementLock() async throws {
        let root = try fixture(); defer { try? FileManager.default.removeItem(at: root) }
        let gate = PendingRetirementGate(); defer { gate.release.signal() }
        let retiring = try HostsTransactionEngine(isolatedTestDirectory: root, fault: { gate.intercept($0) })
        let second = try HostsTransactionEngine(isolatedTestDirectory: root), before = try await second.readState(), r = retirement(before)
        let retirementTask = Task { try await retiring.retireUncommitted(r) }
        for _ in 0..<100 { if gate.entered { break }; try await Task.sleep(nanoseconds: 5_000_000) }
        XCTAssertTrue(gate.entered, "Retirement never reached the locked persistence boundary")
        let lateTask = Task { try await second.apply(r.request) }
        try await Task.sleep(nanoseconds: 30_000_000)
        gate.release.signal()
        let resolution = try await retirementTask.value; XCTAssertTrue(resolution.retired)
        do { _ = try await lateTask.value; XCTFail("Apply queued behind retirement lock still wrote") }
        catch { guard case EdgeSwitchError.conflict(let message) = error, message.contains("退役") else { XCTFail("Expected retired-ID rejection: \(error)"); return } }
        let current = try await second.readState(); XCTAssertEqual(current, before)
    }
    func testFailureBeforeRetirementPersistDoesNotAcknowledgeOrLeaveTombstone() async throws {
        let root = try fixture(); defer { try? FileManager.default.removeItem(at: root) }
        let engine = try HostsTransactionEngine(isolatedTestDirectory: root, fault: { if $0 == .beforeRetirementPersist { throw EdgeSwitchError.io("fixture ledger unavailable") } })
        let before = try await engine.readState(), r = retirement(before)
        do { _ = try await engine.retireUncommitted(r); XCTFail("Unpersisted retirement was acknowledged") } catch {}
        XCTAssertFalse(FileManager.default.fileExists(atPath: journal(root, r.request.id).path))
        let state = try await engine.readState(); XCTAssertEqual(state, before)
    }
    func testLostRetirementReplyAfterPersistRecoversTombstoneOnRestart() async throws {
        let root = try fixture(); defer { try? FileManager.default.removeItem(at: root) }
        let engine = try HostsTransactionEngine(isolatedTestDirectory: root, fault: { if $0 == .afterRetirementPersist { throw EdgeSwitchError.io("fixture lost reply after durable retirement") } })
        let r = retirement(try await engine.readState())
        do { _ = try await engine.retireUncommitted(r); XCTFail("Post-persist reply fault ignored") } catch {}
        let restarted = try HostsTransactionEngine(isolatedTestDirectory: root)
        let resolution = try await restarted.retireUncommitted(r); XCTAssertTrue(resolution.retired)
        await assertRetiredApplyRejected(restarted, r.request)
    }
    func testPriorSwapWithRestoredBeforeBlocksOrdinaryLookupAndReplayToo() async throws {
        let root = try fixture(); defer { try? FileManager.default.removeItem(at: root) }
        let engine = try HostsTransactionEngine(isolatedTestDirectory: root, fault: { if $0 == .afterSwap { throw EdgeSwitchError.io("post-swap failure") } })
        let r = retirement(try await engine.readState()), original = try Data(contentsOf: root.appendingPathComponent("hosts"))
        do { _ = try await engine.apply(r.request) } catch {}
        try original.write(to: root.appendingPathComponent("hosts"), options: .atomic)
        let beforeLog = try Data(contentsOf: journal(root, r.request.id))
        let restarted = try HostsTransactionEngine(isolatedTestDirectory: root)
        do { _ = try await restarted.status(requestID: r.request.id); XCTFail("Prior swap was incorrectly reported as absent/uncommitted") }
        catch { guard case EdgeSwitchError.uncertain = error else { XCTFail("Expected uncertainty with durable swap evidence: \(error)"); return } }
        do { _ = try await restarted.apply(r.request); XCTFail("Same original UUID reapplied after an actual swap and external restore") }
        catch { guard case EdgeSwitchError.uncertain = error else { XCTFail("Expected refusal of ambiguous replay: \(error)"); return } }
        XCTAssertEqual(try Data(contentsOf: root.appendingPathComponent("hosts")), original)
        XCTAssertEqual(try Data(contentsOf: journal(root, r.request.id)), beforeLog)
    }
    func testMalformedJournalStopsAdmissionBeforePruningUnresolvedBackup() async throws {
        let root = try fixture(); defer { try? FileManager.default.removeItem(at: root) }
        let engine = try HostsTransactionEngine(isolatedTestDirectory: root, fault: { if $0 == .beforeFinalCheck { throw EdgeSwitchError.io("pre-swap failure") } })
        let before = try await engine.readState(), r = retirement(before)
        do { _ = try await engine.apply(r.request) } catch {}
        let path = journal(root, r.request.id)
        var corrupted = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: path)) as? [String: Any])
        corrupted["payloadDigest"] = String(repeating: "a", count: 64)
        let corruption = try JSONSerialization.data(withJSONObject: corrupted); try corruption.write(to: path)
        let backup = root.appendingPathComponent("state/backups/before-" + r.request.id.uuidString + ".hosts")
        try FileManager.default.setAttributes([.modificationDate: Date(timeIntervalSince1970: 1)], ofItemAtPath: backup.path)
        for i in 0..<21 {
            try Data("# dummy evidence fixture\n".utf8).write(to: root.appendingPathComponent("state/backups/dummy-\(i).hosts"))
        }
        let healthy = try HostsTransactionEngine(isolatedTestDirectory: root)
        do { _ = try await healthy.apply(ChangeRequest(expectedDigest: before.digest, mappings: [])); XCTFail("Malformed journal accepted for new admission") } catch {}
        XCTAssertTrue(FileManager.default.fileExists(atPath: backup.path), "Admission discarded evidence before noticing a malformed journal")
        XCTAssertEqual(try Data(contentsOf: path), corruption)
        let state = try await healthy.readState(); XCTAssertEqual(state, before)
    }
}

private final class PendingRetirementGate: @unchecked Sendable {
    let release = DispatchSemaphore(value: 0)
    private let lock = NSLock()
    private var reached = false
    var entered: Bool { lock.lock(); defer { lock.unlock() }; return reached }
    func intercept(_ stage: TransactionStage) {
        guard stage == .beforeRetirementPersist else { return }
        lock.lock(); reached = true; lock.unlock()
        _ = release.wait(timeout: .now() + 3)
    }
}
