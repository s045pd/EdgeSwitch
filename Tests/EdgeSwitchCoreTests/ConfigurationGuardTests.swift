import XCTest
@testable import EdgeSwitchCore

final class ConfigurationGuardTests:XCTestCase {
    func testPreviewRejectsLocalEditsWithoutDiscardingThem() throws {
        var a = DomainRecord(hostname:"a.example")
        a.candidates = [Candidate(ip:"1.1.1.1")]
        let expected = LocalConfigurationExpectation(domains:[a])
        XCTAssertNoThrow(try expected.validateCurrent([a]))
        let b = DomainRecord(hostname:"b.example")
        XCTAssertThrowsError(try expected.validateCurrent([a,b]))
        var edited = a; edited.settings.path = "/changed"
        XCTAssertThrowsError(try expected.validateCurrent([edited]))
        edited = a; edited.candidates.append(Candidate(ip:"8.8.8.8"))
        XCTAssertThrowsError(try expected.validateCurrent([edited]))
        XCTAssertThrowsError(try expected.validateCurrent([]))
    }
    func testOldHTTPResultsCannotBecomeCurrentWSSOrAnotherPathResults() {
        let a = DomainRecord(hostname:"a.example"), network = UUID()
        let context = DetectionContext(domain:a,networkID:network)
        XCTAssertTrue(context.isCurrent(domain:a,networkID:network))
        var changed = a; changed.settings.mode = .websocket
        XCTAssertFalse(context.isCurrent(domain:changed,networkID:network))
        changed = a; changed.settings.path = "/socket"
        XCTAssertFalse(context.isCurrent(domain:changed,networkID:network))
        changed = a; changed.settings.port = 8443
        XCTAssertFalse(context.isCurrent(domain:changed,networkID:network))
        changed = a; changed.hostname = "renamed.example"
        XCTAssertFalse(context.isCurrent(domain:changed,networkID:network))
        XCTAssertFalse(context.isCurrent(domain:a,networkID:UUID()))
        XCTAssertFalse(context.isCurrent(domain:nil,networkID:network))
    }
}
