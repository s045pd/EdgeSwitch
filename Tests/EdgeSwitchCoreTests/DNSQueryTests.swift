import XCTest
import Foundation
@testable import EdgeSwitchCore

final class DNSQueryTests: XCTestCase {
    func testDoHUsesFixedTrustedHTTPSResolverAndNoSystemDNS() throws {
        for resolver in DNSResolver.allCases {
            let c = try DNSQueryService.command(hostname: "example.com", type: "AAAA", resolver: resolver)
            XCTAssertEqual(c.executable, "/usr/bin/curl"); XCTAssertEqual(c.arguments.first, "-q")
            XCTAssertTrue(c.arguments.contains("Accept: application/dns-json"))
            XCTAssertTrue(c.arguments.contains("--resolve"))
            let urlIndex = try XCTUnwrap(c.arguments.firstIndex(of: "--url"))
            let url = try XCTUnwrap(URLComponents(string: c.arguments[urlIndex + 1]))
            XCTAssertEqual(url.scheme, "https"); XCTAssertEqual(url.host, resolver.hostname)
            XCTAssertEqual(url.queryItems?.first(where: { $0.name == "name" })?.value, "example.com")
            XCTAssertEqual(url.queryItems?.first(where: { $0.name == "type" })?.value, "AAAA")
            XCTAssertEqual(c.environment, ProcessCommand.restrictedEnvironment)
            XCTAssertFalse(c.arguments.contains("--insecure")); XCTAssertFalse(c.arguments.contains("--location"))
        }
        XCTAssertThrowsError(try DNSQueryService.command(hostname: "example.com", type: "TXT", resolver: .cloudflare))
        XCTAssertThrowsError(try DNSQueryService.command(hostname: "example.com&name=evil", type: "A", resolver: .google))
    }
    func testDecodePublicARecordsAndPreserveTTLProvenance() throws {
        let time = Date(timeIntervalSince1970: 42)
        let body = Data(#"{"Status":0,"Question":[{"name":"example.com.","type":1}],"Answer":[{"name":"example.com.","type":1,"TTL":300,"data":"1.1.1.1"},{"name":"example.com.","type":1,"TTL":120,"data":"1.1.1.1"},{"name":"example.com.","type":1,"TTL":300,"data":"127.0.0.1"}]}"#.utf8)
        let candidates = try DNSQueryService.decode(body, hostname: "example.com", type: "A", resolver: .cloudflare, date: time)
        XCTAssertEqual(candidates.count, 1); XCTAssertEqual(candidates.first?.ip, "1.1.1.1")
        XCTAssertEqual(candidates.first?.source, .dns); XCTAssertEqual(candidates.first?.dns?.resolver, DNSResolver.cloudflare.label)
        XCTAssertEqual(candidates.first?.dns?.recordType, "A"); XCTAssertEqual(candidates.first?.dns?.ttl, 120)
        XCTAssertEqual(candidates.first?.dns?.queriedAt, time)
    }
    func testDecodeCNAMEChainButNotUnrelatedOrWrongFamilyAnswers() throws {
        let body = Data(#"{"Status":0,"Answer":[{"name":"example.com.","type":5,"TTL":20,"data":"cdn.example.net."},{"name":"cdn.example.net.","type":28,"TTL":25,"data":"2606:4700:4700:0:0:0:0:1111"},{"name":"unrelated.example.","type":28,"TTL":1,"data":"2606:4700:4700::1001"},{"name":"cdn.example.net.","type":1,"TTL":1,"data":"1.1.1.1"}]}"#.utf8)
        let c = try DNSQueryService.decode(body, hostname: "example.com", type: "AAAA", resolver: .google, date: Date())
        XCTAssertEqual(c.map(\.ip), ["2606:4700:4700::1111"])
        XCTAssertEqual(c.first?.dns?.recordType, "AAAA")
        XCTAssertEqual(c.first?.dns?.ttl, 20, "CNAME TTL limits address validity")
    }
    func testDNSFailureTruncationMismatchAndInvalidBodyAreExplicitErrors() {
        for payload in [#"{"Status":3}"#, #"{"Status":2}"#, #"{"Status":0,"TC":true}"#,
                        #"{"Status":0,"Question":[{"name":"different.com.","type":1}]}"#, "not JSON"] {
            XCTAssertThrowsError(try DNSQueryService.decode(Data(payload.utf8), hostname: "example.com", type: "A", resolver: .cloudflare, date: Date()))
        }
        XCTAssertThrowsError(try DNSQueryService.decode(Data(repeating: 32, count: ProbeLimits.maxBodyBytes + 1), hostname: "example.com", type: "A", resolver: .google, date: Date()))
    }
    func testEmptyDNSAnswersAreNotInvented() throws {
        let c = try DNSQueryService.decode(Data(#"{"Status":0}"#.utf8), hostname: "example.com", type: "A", resolver: .google, date: Date())
        XCTAssertTrue(c.isEmpty)
    }
    func testRepeatedCNAMEUsesShortestTTLInEveryOrdering() throws {
        for ttls in [[60, 20], [20, 60]] {
            let body = try JSONSerialization.data(withJSONObject: ["Status": 0, "Answer": [
                ["name": "example.com.", "type": 5, "TTL": ttls[0], "data": "cdn.example.net."],
                ["name": "example.com.", "type": 5, "TTL": ttls[1], "data": "cdn.example.net."],
                ["name": "cdn.example.net.", "type": 1, "TTL": 100, "data": "1.1.1.1"]]])
            let c = try DNSQueryService.decode(body, hostname: "example.com", type: "A", resolver: .google, date: Date())
            XCTAssertEqual(c.first?.dns?.ttl, 20)
        }
    }
    func testDNSCandidateMergeDeduplicatesAndRejectsOversizedPublicAnswers() throws {
        let candidates = try DNSQueryService.merge([Candidate(ip: "1.1.1.1"), Candidate(ip: "1.1.1.1"), Candidate(ip: "2606:4700:4700::1111")])
        XCTAssertEqual(candidates.map(\.ip), ["1.1.1.1", "2606:4700:4700::1111"])
        XCTAssertThrowsError(try DNSQueryService.merge((1...65).map { Candidate(ip: "1.1.1.\($0)") }))
        let answers = (1...65).map { ["name": "example.com.", "type": 1, "TTL": 30, "data": "1.1.1.\($0)"] as [String: Any] }
        let body = try JSONSerialization.data(withJSONObject: ["Status": 0, "Answer": answers])
        XCTAssertThrowsError(try DNSQueryService.decode(body, hostname: "example.com", type: "A", resolver: .google, date: Date()))
    }
}
