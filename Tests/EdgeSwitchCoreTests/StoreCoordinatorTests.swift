import XCTest
@testable import EdgeSwitchCore
final class StoreCoordinatorTests: XCTestCase {
    func testStoreAtomicRoundTripExportImportDoesNotApply() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("EdgeSwitch-store-" + UUID().uuidString); defer { try? FileManager.default.removeItem(at: dir) }
        let store = try DomainStore(directory: dir); var snapshot = StoreSnapshot(); var d = DomainRecord(hostname: "example.com")
        d.candidates = [Candidate(ip:"1.1.1.1")]; d.desiredIPv4 = "1.1.1.1"; snapshot.domains = [d]
        try await store.save(snapshot); let loaded = try await store.load(); XCTAssertEqual(loaded.domains,snapshot.domains)
        let data = try DomainStore.exportConfiguration(snapshot.domains), imported = try DomainStore.previewImport(data)
        XCTAssertNil(imported[0].desiredIPv4); XCTAssertNil(imported[0].candidates[0].result); XCTAssertEqual(imported[0].candidates[0].source,.imported)
        var invalid = snapshot; invalid.domains.append(d); XCTAssertThrowsError(try DomainStore.validate(invalid.domains))
        XCTAssertThrowsError(try DomainStore.previewImport(Data(repeating:65,count:524_289)))
    }
    func testTwoUsersUnknownMappingsPreservedUndoAndExternalEdits() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("EdgeSwitch-test-"+UUID().uuidString); defer { try? FileManager.default.removeItem(at:dir) }
        try FileManager.default.createDirectory(at:dir,withIntermediateDirectories:true,attributes:[.posixPermissions:0o700]); try Data("127.0.0.1 localhost\n".utf8).write(to:dir.appendingPathComponent("hosts"))
        let helper = try HostsTransactionEngine(isolatedTestDirectory:dir), coordinator = OverrideCoordinator(helper:helper)
        let secondUser = HostMapping(hostname:"another.example",ipv4:"8.8.8.8")
        let p1 = try await coordinator.preview(changes:["another.example":secondUser]); _ = try await coordinator.commit(p1)
        let p2 = try await coordinator.preview(changes:["example.com":HostMapping(hostname:"example.com",ipv4:"1.1.1.1")]); let r2 = try await coordinator.commit(p2)
        XCTAssertTrue(r2.state.mappings.contains(secondUser)); let undo = UndoRecord(before:p2.before.mappings,afterManagedDigest:r2.state.managedDigest,requestID:r2.id)
        let hosts = dir.appendingPathComponent("hosts"); var bytes = try Data(contentsOf:hosts); bytes.append(Data("9.9.9.9 external.example\n".utf8)); try bytes.write(to:hosts)
        let p3 = try await coordinator.previewUndo(undo); _ = try await coordinator.commit(p3)
        XCTAssertTrue(String(decoding:try Data(contentsOf:hosts),as:UTF8.self).contains("external.example"))
        let current = try await coordinator.readState(); XCTAssertEqual(current.mappings,[secondUser])
        let restored = try await coordinator.preview(changes:["another.example":Optional<HostMapping>.none]); _ = try await coordinator.commit(restored)
        let all = try await coordinator.readState(); XCTAssertTrue(all.mappings.isEmpty)
    }
    func testRenameIsOneTransactionAndUndoRejectsChangedManagedBlock() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("EdgeSwitch-test-"+UUID().uuidString); defer { try? FileManager.default.removeItem(at:dir) }
        try FileManager.default.createDirectory(at:dir,withIntermediateDirectories:true,attributes:[.posixPermissions:0o700]); try Data().write(to:dir.appendingPathComponent("hosts"))
        let engine = try HostsTransactionEngine(isolatedTestDirectory:dir), c = OverrideCoordinator(helper:engine)
        let old = try await c.preview(changes:["old.example":HostMapping(hostname:"old.example",ipv4:"1.1.1.1")]); _ = try await c.commit(old)
        let rename = try await c.preview(changes:["old.example":Optional<HostMapping>.none,"new.example":HostMapping(hostname:"new.example",ipv4:"1.1.1.1")]); let receipt = try await c.commit(rename)
        XCTAssertEqual(receipt.state.mappings.map(\.hostname),["new.example"])
        let unrelated = try await c.preview(changes:["third.example":HostMapping(hostname:"third.example",ipv4:"8.8.8.8")]); _ = try await c.commit(unrelated)
        do { _ = try await c.previewUndo(UndoRecord(before:rename.before.mappings,afterManagedDigest:receipt.state.managedDigest,requestID:receipt.id)); XCTFail("unsafe undo") } catch {}
    }
    func testLogBoundedAndDiagnosticHasNoHostData() async throws {
        let log = ActivityLog(); for _ in 0..<520 { await log.append("secret.example 1.1.1.1") }
        let items = await log.snapshot(); XCTAssertEqual(items.count,500)
        let export = try await log.redactedExport(); XCTAssertFalse(String(decoding:export,as:UTF8.self).contains("secret"))
    }
}
extension StoreCoordinatorTests {
    func testMutationDerivedFromSnapshotDoesNotGetFreshDigestForStaleIP() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("EdgeSwitch-test-"+UUID().uuidString); defer { try? FileManager.default.removeItem(at:dir) }
        try FileManager.default.createDirectory(at:dir,withIntermediateDirectories:true,attributes:[.posixPermissions:0o700]); try Data().write(to:dir.appendingPathComponent("hosts"))
        let e = try HostsTransactionEngine(isolatedTestDirectory:dir), c = OverrideCoordinator(helper:e)
        let initial = try await c.preview(changes:["old.example":HostMapping(hostname:"old.example",ipv4:"1.1.1.1")]); _ = try await c.commit(initial)
        let snapshot = try await c.readState()
        let external = try await c.preview(changes:["old.example":HostMapping(hostname:"old.example",ipv4:"8.8.8.8")]); _ = try await c.commit(external)
        do { _ = try await c.preview(changes:["old.example":Optional<HostMapping>.none,"new.example":HostMapping(hostname:"new.example",ipv4:"1.1.1.1")],expectedState:snapshot); XCTFail("stale IP derived before new digest was applied") } catch { XCTAssertEqual(error as? EdgeSwitchError,.versionConflict) }
    }
}
extension StoreCoordinatorTests {
    func testCorruptConfigurationLoadDoesNotOverwriteEvidence() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("EdgeSwitch-store-"+UUID().uuidString); defer { try? FileManager.default.removeItem(at:dir) }
        let store = try DomainStore(directory:dir), corrupt = Data("{corrupt config evidence".utf8), path = dir.appendingPathComponent("configuration-v1.json")
        try corrupt.write(to:path)
        do { _ = try await store.load(); XCTFail("corruption silently accepted") } catch {}
        XCTAssertEqual(try Data(contentsOf:path),corrupt)
    }
}
