import XCTest
@testable import EdgeSwitchCore
final class HelperSecurityTests:XCTestCase {
    func testSigningPolicyRejectsArbitraryIDsMalformedTeamsAndNoUnsignedFallback() throws {
        XCTAssertThrowsError(try SigningPolicy.requirement(identifier:"evil.app",team:"ABCDEFGHIJ"))
        for bad in ["", "*", "abc", "ABCDEFGHI\" or true", "abcdefghij"] { XCTAssertThrowsError(try SigningPolicy.requirement(identifier:HelperConstants.appIdentifier,team:bad)) }
        let requirement = try SigningPolicy.requirement(identifier:HelperConstants.appIdentifier,team:"ABCDEFGHIJ")
        XCTAssertTrue(requirement.contains("anchor apple generic")); XCTAssertTrue(requirement.contains("identifier \"com.edgeswitch.app\"")); XCTAssertTrue(requirement.contains("subject.OU"))
        XCTAssertThrowsError(try SigningPolicy.currentTeam(expectedIdentifier:HelperConstants.appIdentifier)) // Test binary is not that trusted app.
    }
    func testWireRevalidatesLengthVersionDuplicateMappingsInjection() throws {
        let r = ChangeRequest(expectedDigest:String(repeating:"a",count:64),mappings:[HostMapping(hostname:"example.com",ipv4:"1.1.1.1")])
        XCTAssertEqual(try HelperWire.decodeRequest(JSONEncoder().encode(r)),r)
        var bad = r; bad.version = 2; XCTAssertThrowsError(try HelperWire.decodeRequest(JSONEncoder().encode(bad)))
        bad = r; bad.mappings[0].hostname = "example.com\nother.example"; XCTAssertThrowsError(try HelperWire.decodeRequest(JSONEncoder().encode(bad)))
        bad = r; bad.mappings.append(bad.mappings[0]); XCTAssertThrowsError(try HelperWire.decodeRequest(JSONEncoder().encode(bad)))
        XCTAssertThrowsError(try HelperWire.decodeRequest(Data(repeating:32,count:65_537)))
    }
}
@objc private protocol RestrictedTestProtocol { func echo(reply:@escaping (String)->Void) }
private final class RestrictedEcho:NSObject,RestrictedTestProtocol {
    func echo(reply:@escaping (String)->Void) { reply("must not be reached") }
}
private final class RestrictedDelegate:NSObject,NSXPCListenerDelegate {
    let requirement:String; let exported = RestrictedEcho()
    init(_ requirement:String) { self.requirement = requirement }
    func listener(_ listener:NSXPCListener,shouldAcceptNewConnection connection:NSXPCConnection) -> Bool {
        connection.setCodeSigningRequirement(requirement)
        connection.exportedInterface = NSXPCInterface(with:RestrictedTestProtocol.self); connection.exportedObject = exported; connection.resume(); return true
    }
}
extension HelperSecurityTests {
    func testAppleXPCRejectsUnsignedOrWrongIdentityCaller() async throws {
        let rejected = expectation(description:"Apple rejected caller signature")
        let requirement = try SigningPolicy.requirement(identifier:HelperConstants.appIdentifier,team:"ABCDEFGHIJ")
        let delegate = RestrictedDelegate(requirement), listener = NSXPCListener.anonymous(); listener.delegate = delegate; listener.resume()
        let client = NSXPCConnection(listenerEndpoint:listener.endpoint); client.remoteObjectInterface = NSXPCInterface(with:RestrictedTestProtocol.self); client.resume()
        defer { client.invalidate(); listener.invalidate() }
        let proxy = client.remoteObjectProxyWithErrorHandler { error in
            XCTAssertTrue([NSXPCConnectionInterrupted,NSXPCConnectionInvalid,NSXPCConnectionCodeSigningRequirementFailure].contains((error as NSError).code), "Apple XPC rejection: \(error)"); rejected.fulfill()
        } as! RestrictedTestProtocol
        proxy.echo { _ in XCTFail("invalid caller reached exported implementation"); rejected.fulfill() }
        await fulfillment(of:[rejected],timeout:5)
        withExtendedLifetime(delegate) {}
    }
}
