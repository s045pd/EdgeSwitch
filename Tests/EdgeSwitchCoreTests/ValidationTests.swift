import XCTest
@testable import EdgeSwitchCore
final class ValidationTests: XCTestCase {
    func testDomainNormalizationAndIndependentURLSettings() throws {
        XCTAssertEqual(try DomainValidator.hostname("WWW.Example.COM."), "www.example.com")
        let d = try DomainValidator.parse("https://Example.com:8443/health?ready=1")
        XCTAssertEqual(d.hostname, "example.com"); XCTAssertEqual(d.port, 8443)
        XCTAssertEqual(d.scheme, "https"); XCTAssertEqual(d.path, "/health?ready=1")
        XCTAssertEqual(try DomainValidator.hostname("xn--bcher-kva.example"), "xn--bcher-kva.example")
    }
    func testRejectsDomainInjectionAndUnvalidatedUnicode() {
        for bad in ["evil.com\n1.1.1.1 other.com", " evil.com", "a b.com", "*.example.com", "-x.com", "a..com", "foo", "127.0.0.1", "https://user:pass@example.com", "https://u@example.com", "bücher.de", "xn--.example", "--help", "https://example.com/#secret", "https://example.com/%0aX", "x.com\u{7f}"] {
            XCTAssertThrowsError(try DomainValidator.parse(bad), bad)
        }
    }
    func testPublicIPsCanonicalizeAndDeduplicate() throws {
        XCTAssertEqual(try IPValidator.normalize("1.1.1.1"), "1.1.1.1")
        XCTAssertEqual(try IPValidator.normalize("2606:4700:4700:0:0:0:0:1111"), "2606:4700:4700::1111")
        XCTAssertEqual(try IPValidator.batch("1.1.1.1\n8.8.8.8,1.1.1.1\n2606:4700::1111"), ["1.1.1.1", "8.8.8.8", "2606:4700::1111"])
    }
    func testRejectsSpecialAndMalformedIPs() {
        for bad in ["127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.0.1", "169.254.1.1", "100.64.0.1", "0.0.0.0", "224.0.0.1", "255.255.255.255", "192.0.2.1", "198.18.0.1", "203.0.113.1", "::", "::1", "fe80::1", "fc00::1", "ff02::1", "2001:db8::1", "::ffff:127.0.0.1", "::ffff:8.8.8.8", "64:ff9b::a00:1", "1.1.1.1 x.com", "1.1.1.1\n", "8.8.8.8%en0", "1.1.1.01", "--help"] {
            XCTAssertThrowsError(try IPValidator.normalize(bad), bad)
        }
    }
    func testProbeModeMigrationAndRoundTrip() throws {
        let legacy = Data(#"{"scheme":"https","port":443,"path":"/","expectedStatusCodes":[200,204]}"#.utf8)
        let settings = try JSONDecoder().decode(ProbeSettings.self,from:legacy)
        let encoded = try JSONSerialization.jsonObject(with:JSONEncoder().encode(settings)) as! [String:Any]
        XCTAssertEqual(encoded["mode"] as? String,"http")
        let ws = Data(#"{"mode":"websocket","scheme":"https","port":443,"path":"/ws","expectedStatusCodes":[200,204]}"#.utf8)
        let decoded = try JSONDecoder().decode(ProbeSettings.self,from:ws)
        let roundTrip = try JSONSerialization.jsonObject(with:JSONEncoder().encode(decoded)) as! [String:Any]
        XCTAssertEqual(roundTrip["mode"] as? String,"websocket")
    }
    func testWebSocketURLKeepsDomainPortAndPathSeparate() throws {
        let ws = try DomainValidator.parse("wss://Example.com:8443/node/ws?ed=2048")
        XCTAssertEqual(ws.hostname,"example.com"); XCTAssertEqual(ws.scheme,"https")
        XCTAssertEqual(ws.port,8443); XCTAssertEqual(ws.path,"/node/ws?ed=2048")
        let plain = try DomainValidator.parse("ws://example.com/ws")
        XCTAssertEqual(plain.scheme,"http")
        XCTAssertThrowsError(try DomainValidator.parse("wss://user:secret@example.com/ws"))
    }
}
