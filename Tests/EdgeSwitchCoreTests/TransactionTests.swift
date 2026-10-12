import XCTest
@testable import EdgeSwitchCore
final class TransactionTests: XCTestCase {
    func fixture(_ source: String = "127.0.0.1 localhost\n# custom\n") throws -> URL {
        let d = FileManager.default.temporaryDirectory.appendingPathComponent("EdgeSwitch-test-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: d, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try Data(source.utf8).write(to: d.appendingPathComponent("hosts")); return d
    }
    func testApplyReplaceRestoreReadbackAndIdempotency() async throws {
        let dir = try fixture(); defer { try? FileManager.default.removeItem(at: dir) }; let e = try HostsTransactionEngine(isolatedTestDirectory: dir)
        let before = try await e.readState(); let req = ChangeRequest(expectedDigest: before.digest, mappings: [HostMapping(hostname: "example.com", ipv4: "1.1.1.1")])
        let first = try await e.apply(req), again = try await e.apply(req)
        XCTAssertEqual(first, again); XCTAssertTrue(first.readbackVerified)
        let replaced = try await e.apply(ChangeRequest(expectedDigest: first.state.digest, mappings: [HostMapping(hostname: "example.com", ipv6: "2606:4700::1111")]))
        XCTAssertNil(replaced.state.mappings.first?.ipv4)
        _ = try await e.apply(ChangeRequest(expectedDigest: replaced.state.digest, mappings: []))
        XCTAssertEqual(try Data(contentsOf: dir.appendingPathComponent("hosts")), Data("127.0.0.1 localhost\n# custom\n".utf8))
        var changed = req; changed.mappings = [HostMapping(hostname: "example.com", ipv4: "8.8.8.8")]
        do { _ = try await e.apply(changed); XCTFail("ID payload reuse accepted") } catch {}
    }
    func testExternalCASPreventsLostEdit() async throws {
        let dir = try fixture(); defer { try? FileManager.default.removeItem(at: dir) }; let e = try HostsTransactionEngine(isolatedTestDirectory: dir)
        let before = try await e.readState(); let bytes = Data("# concurrent external\n".utf8); try bytes.write(to: dir.appendingPathComponent("hosts"))
        do { _ = try await e.apply(ChangeRequest(expectedDigest: before.digest, mappings: [HostMapping(hostname: "example.com", ipv4: "1.1.1.1")])); XCTFail("CAS accepted stale file") } catch { XCTAssertEqual(error as? EdgeSwitchError, .versionConflict) }
        XCTAssertEqual(try Data(contentsOf: dir.appendingPathComponent("hosts")), bytes)
    }
    func testFaultsBeforeCommitLeaveOriginalBytes() async throws {
        for stage in [TransactionStage.beforeBackup, .duringWrite, .beforeFinalCheck] {
            let dir = try fixture(); defer { try? FileManager.default.removeItem(at: dir) }; let original = try Data(contentsOf: dir.appendingPathComponent("hosts"))
            let e = try HostsTransactionEngine(isolatedTestDirectory: dir, fault: { if $0 == stage { throw EdgeSwitchError.io("injected disk/backup failure") } })
            let state = try await e.readState()
            do { _ = try await e.apply(ChangeRequest(expectedDigest: state.digest, mappings: [HostMapping(hostname: "example.com", ipv4: "1.1.1.1")])); XCTFail("Fault ignored") } catch {}
            XCTAssertEqual(try Data(contentsOf: dir.appendingPathComponent("hosts")), original)
        }
    }
    func testRecoverCrashAfterSwapBeforeReceiptPersisted() async throws {
        let dir = try fixture(); defer { try? FileManager.default.removeItem(at: dir) }
        let broken = try HostsTransactionEngine(isolatedTestDirectory: dir, fault: { if $0 == .afterSwap { throw EdgeSwitchError.io("crash after swap") } })
        let state = try await broken.readState(); let req = ChangeRequest(expectedDigest: state.digest, mappings: [HostMapping(hostname: "example.com", ipv4: "1.1.1.1")])
        do { _ = try await broken.apply(req); XCTFail("crash ignored") } catch {}
        let restarted = try HostsTransactionEngine(isolatedTestDirectory: dir)
        let recovered = try await restarted.status(requestID: req.id)
        XCTAssertEqual(recovered?.state.mappings, req.mappings); XCTAssertEqual(recovered?.readbackVerified, true)
        let replay = try await restarted.apply(req); XCTAssertEqual(replay.id, req.id)
    }
    func testLateExternalEditPreservedInDisplacedBackupAndReportedUncertain() async throws {
        let dir = try fixture(); defer { try? FileManager.default.removeItem(at: dir) }; let late = Data("# late editor must not be lost\n127.0.0.1 localhost\n".utf8)
        let e = try HostsTransactionEngine(isolatedTestDirectory: dir, fault: { if $0 == .afterFinalCheck { try late.write(to: dir.appendingPathComponent("hosts"), options: .atomic) } })
        let state = try await e.readState()
        do { _ = try await e.apply(ChangeRequest(expectedDigest: state.digest, mappings: [HostMapping(hostname: "example.com", ipv4: "1.1.1.1")])); XCTFail("late race not reported") } catch { guard case EdgeSwitchError.uncertain = error else { XCTFail("must report uncertain after swap: \(error)"); return } }
        let backups = try FileManager.default.contentsOfDirectory(at: dir.appendingPathComponent("state/backups"), includingPropertiesForKeys: nil)
        XCTAssertTrue(backups.contains { (try? Data(contentsOf: $0)) == late })
    }
    func testCrashImmediatelyAfterExchangeRevalidatesDisplacedOriginal() async throws {
        for lateEdit in [false,true] {
            let dir = try fixture(); defer { try? FileManager.default.removeItem(at:dir) }
            let e = try HostsTransactionEngine(isolatedTestDirectory:dir,fault:{ stage in
                if stage == .afterFinalCheck && lateEdit { try Data("# late race at crash\n".utf8).write(to:dir.appendingPathComponent("hosts"),options:.atomic) }
                if stage == .immediatelyAfterSwap { throw EdgeSwitchError.io("crash before displaced archive") }
            })
            let state = try await e.readState(), req = ChangeRequest(expectedDigest:try await e.readState().digest,mappings:[HostMapping(hostname:"example.com",ipv4:"1.1.1.1")]); _ = state
            do { _ = try await e.apply(req); XCTFail("crash ignored") } catch {}
            let restarted = try HostsTransactionEngine(isolatedTestDirectory:dir)
            if lateEdit { do { _ = try await restarted.status(requestID:req.id); XCTFail("late edit falsely recovered as success") } catch {} }
            else { let r = try await restarted.status(requestID:req.id); XCTAssertEqual(r?.readbackVerified,true) }
        }
    }
    func testReadbackFaultNeverClaimsSuccess() async throws {
        let dir = try fixture(); defer { try? FileManager.default.removeItem(at: dir) }
        let e = try HostsTransactionEngine(isolatedTestDirectory: dir, fault: { if $0 == .readback { throw EdgeSwitchError.io("read failed") } })
        let state = try await e.readState()
        do { _ = try await e.apply(ChangeRequest(expectedDigest: state.digest, mappings: [HostMapping(hostname: "example.com", ipv4: "1.1.1.1")])); XCTFail("false success") } catch { guard case EdgeSwitchError.uncertain = error else { XCTFail("must report potentially committed"); return } }
    }
    func testRejectsSymlinkTargetAndBadPermissions() async throws {
        let dir = try fixture(); defer { try? FileManager.default.removeItem(at: dir) }; let hosts = dir.appendingPathComponent("hosts")
        try FileManager.default.removeItem(at: hosts); try FileManager.default.createSymbolicLink(at: hosts, withDestinationURL: URL(fileURLWithPath: "/private/etc/hosts"))
        let e = try HostsTransactionEngine(isolatedTestDirectory: dir)
        do { _ = try await e.readState(); XCTFail("symlink accepted") } catch {}
    }
}
extension TransactionTests {
    func testRejectsFIFOWithoutBlocking() async throws {
        let dir = try fixture(); defer { try? FileManager.default.removeItem(at:dir) }; let path = dir.appendingPathComponent("hosts").path
        try FileManager.default.removeItem(atPath:path); XCTAssertEqual(mkfifo(path,0o600),0)
        let engine = try HostsTransactionEngine(isolatedTestDirectory:dir); let start = Date()
        do { _ = try await engine.readState(); XCTFail("FIFO accepted") } catch {}
        XCTAssertLessThan(Date().timeIntervalSince(start),1)
    }
    func testPrecommitStagingRecoveryAndBoundedFailures() async throws {
        let dir = try fixture(); defer { try? FileManager.default.removeItem(at:dir) }; let e = try HostsTransactionEngine(isolatedTestDirectory:dir)
        let state = try await e.readState(), req = ChangeRequest(expectedDigest:try await e.readState().digest,mappings:[HostMapping(hostname:"example.com",ipv4:"1.1.1.1")])
        let broken = try HostsTransactionEngine(isolatedTestDirectory:dir,fault:{ if $0 == .beforeFinalCheck { throw EdgeSwitchError.io("staging failure") } })
        do { _ = try await broken.apply(req) } catch {}
        let planned = try HostsDocument(data:Data(contentsOf:dir.appendingPathComponent("hosts"))).replacing(with:req.mappings)
        try planned.write(to:dir.appendingPathComponent(".edgeswitch-"+req.id.uuidString))
        let retry = try await e.apply(req); XCTAssertTrue(retry.readbackVerified)
        _ = try await e.apply(ChangeRequest(expectedDigest:retry.state.digest,mappings:[]))
        for _ in 0..<12 { do { _ = try await broken.apply(ChangeRequest(expectedDigest:state.digest,mappings:req.mappings)) } catch {} }
        let journals = try FileManager.default.contentsOfDirectory(at:dir.appendingPathComponent("state/requests"),includingPropertiesForKeys:nil)
        XCTAssertLessThanOrEqual(journals.count,11)
    }
    func testNoopJournalRetentionBounded() async throws {
        let dir = try fixture(); defer { try? FileManager.default.removeItem(at:dir) }; let e = try HostsTransactionEngine(isolatedTestDirectory:dir), state = try await e.readState()
        for _ in 0..<105 { _ = try await e.apply(ChangeRequest(expectedDigest:state.digest,mappings:[])) }
        let journals = try FileManager.default.contentsOfDirectory(at:dir.appendingPathComponent("state/requests"),includingPropertiesForKeys:nil)
        XCTAssertLessThanOrEqual(journals.count,100)
    }
}
extension TransactionTests {
    func testArchiveProtectionAndSyncFailureAreUncertain() async throws {
        for stage in [TransactionStage.archiveProtection,.archiveSync] {
            let dir = try fixture(); defer { try? FileManager.default.removeItem(at:dir) }
            let e = try HostsTransactionEngine(isolatedTestDirectory:dir,fault:{ if $0 == stage { throw EdgeSwitchError.io("injected archive protection/sync failure") } })
            let req = ChangeRequest(expectedDigest:try await e.readState().digest,mappings:[HostMapping(hostname:"example.com",ipv4:"1.1.1.1")])
            do { _ = try await e.apply(req); XCTFail("archive failure falsely succeeded") } catch { guard case EdgeSwitchError.uncertain = error else { XCTFail("post-commit failure must be uncertain"); continue } }
        }
    }
    func testMaximumLegalJournalReplayAndRestart() async throws {
        let dir = try fixture(); defer { try? FileManager.default.removeItem(at:dir) }; let e = try HostsTransactionEngine(isolatedTestDirectory:dir)
        let rules = (0..<128).map { n in HostMapping(hostname:String(repeating:"a",count:63)+"."+String(repeating:"b",count:63)+"."+String(repeating:"c",count:63)+"."+String(repeating:"d",count:52)+"-\(n).com",ipv4:"1.1.1.1",ipv6:"2606:4700:4700::1111") }
        let first = try await e.apply(ChangeRequest(expectedDigest:try await e.readState().digest,mappings:rules))
        let secondRules = rules.map { HostMapping(hostname:$0.hostname,ipv4:"8.8.8.8",ipv6:"2606:4700:4700::1001") }
        let req = ChangeRequest(expectedDigest:first.state.digest,mappings:secondRules); let second = try await e.apply(req)
        let restarted = try HostsTransactionEngine(isolatedTestDirectory:dir); let replay = try await restarted.apply(req)
        XCTAssertEqual(second,replay)
    }
}
extension TransactionTests {
    func testRemovalLeaseBlocksAllClientsAndOnlyOwnerCanAbort() async throws {
        let dir = try fixture(); defer { try? FileManager.default.removeItem(at:dir) }; let e = try HostsTransactionEngine(isolatedTestDirectory:dir), token = UUID()
        let state = try await e.beginServiceRemoval(token:token,callerUID:501)
        XCTAssertEqual(state.removalLease?.ownerUID,501)
        let request = ChangeRequest(expectedDigest:state.digest,mappings:[HostMapping(hostname:"example.com",ipv4:"1.1.1.1")])
        do { _ = try await e.apply(request); XCTFail("apply allowed during removal") } catch {}
        do { _ = try await e.cancelServiceRemoval(token:token,callerUID:502); XCTFail("other account aborted lease") } catch {}
        let restarted = try HostsTransactionEngine(isolatedTestDirectory:dir)
        do { _ = try await restarted.apply(request); XCTFail("lease lost on restart") } catch {}
        _ = try await restarted.cancelServiceRemoval(token:token,callerUID:501)
        let receipt = try await restarted.apply(request); XCTAssertTrue(receipt.readbackVerified)
        do { _ = try await restarted.beginServiceRemoval(token:UUID(),callerUID:501); XCTFail("active rules uninstalled") } catch {}
    }
}
