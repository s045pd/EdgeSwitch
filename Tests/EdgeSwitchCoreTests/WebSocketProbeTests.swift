import XCTest
import Foundation
import Darwin
import CryptoKit
@testable import EdgeSwitchCore

final class WebSocketProbeTests: XCTestCase {
    private let sampleKey = "dGhlIHNhbXBsZSBub25jZQ=="
    private let sampleAccept = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    private func settings(_ scheme: ProbeScheme = .https) -> ProbeSettings {
        var s = ProbeSettings(); s.mode = .websocket; s.scheme = scheme; return s
    }
    private func value(_ key: String, _ command: ProcessCommand) -> String? {
        guard let i = command.arguments.firstIndex(of: key), i + 1 < command.arguments.count else { return nil }
        return command.arguments[i + 1]
    }
    private func headerValues(_ command: ProcessCommand) -> [String] {
        command.arguments.indices.compactMap { i in
            command.arguments[i] == "--header" && i + 1 < command.arguments.count ? command.arguments[i + 1] : nil
        }
    }
    private func headers(status: Int = 101, fields: [String]? = nil) -> String {
        (["HTTP/1.1 \(status) Fixture"] + (fields ?? ["Upgrade: websocket", "Connection: Upgrade", "Sec-WebSocket-Accept: \(sampleAccept)"]) + ["", ""]).joined(separator: "\r\n")
    }
    private func result(_ request: WebSocketRequest, headers: String? = nil, status: Int = 101,
                        exit: Int32 = 0, ip: String = "1.1.1.1", tls: Double = 0.04,
                        verify: Int = 0, timedOut: Bool = false) throws -> ProcessResult {
        let metrics = try JSONSerialization.data(withJSONObject: ["remote_ip": ip, "http_code": status,
            "time_namelookup": 0.002, "time_connect": 0.012, "time_appconnect": tls,
            "time_starttransfer": 0.072, "ssl_verify_result": verify,
            "redirect_url": status == 302 ? "https://other.example.net/login" : ""])
        var stdout = Data((headers ?? self.headers(status: status)).utf8)
        stdout.append(Data(request.metricsMarker.utf8)); stdout.append(metrics); stdout.append(10)
        return ProcessResult(exitCode: exit, stdout: stdout, stderr: Data(), timedOut: timedOut)
    }
    private func attempt(headers: String? = nil, status: Int = 101, exit: Int32 = 0,
                         ip: String = "1.1.1.1", tls: Double = 0.04, verify: Int = 0,
                         timedOut: Bool = false, scheme: ProbeScheme = .https) throws -> ProbeAttempt {
        let s = settings(scheme)
        let request = try WebSocketProbe.request(hostname: "example.com", ip: "1.1.1.1", settings: s, key: sampleKey)
        return WebSocketProbe.interpret(try result(request, headers: headers, status: status, exit: exit,
            ip: ip, tls: tls, verify: verify, timedOut: timedOut), request: request, expectedIP: "1.1.1.1", settings: s)
    }

    func testAcceptUsesASCIIKeyAndRFC6455KnownVector() {
        XCTAssertEqual(WebSocketProbe.expectedAccept(for: sampleKey), sampleAccept)
    }
    func testCommandPreservesHostnameTLSAndIPv6WithSafeCurlDefaults() throws {
        var s = settings(); s.port = 8443; s.path = "/edge/ws?ed=2048"
        let request = try WebSocketProbe.request(hostname: "EXAMPLE.COM.", ip: "2606:4700:4700::1111", settings: s, key: sampleKey)
        let command = request.command
        XCTAssertEqual(command.executable, "/usr/bin/curl"); XCTAssertEqual(command.arguments.first, "-q")
        XCTAssertEqual(value("--url", command), "https://example.com:8443/edge/ws?ed=2048")
        XCTAssertEqual(value("--resolve", command), "example.com:8443:[2606:4700:4700::1111]")
        XCTAssertTrue(command.arguments.contains("--http1.1"))
        XCTAssertEqual(value("--proxy", command), ""); XCTAssertEqual(value("--noproxy", command), "*")
        XCTAssertEqual(value("--proto", command), "=https"); XCTAssertEqual(value("--max-time", command), "10")
        XCTAssertEqual(value("--connect-timeout", command), "3"); XCTAssertEqual(value("--max-filesize", command), "1024")
        XCTAssertEqual(value("--dump-header", command), "-"); XCTAssertEqual(value("--output", command), "/dev/null")
        XCTAssertEqual(value("--write-out", command), request.metricsMarker + "%{json}\n")
        XCTAssertEqual(Set(headerValues(command)), ["Upgrade: websocket", "Connection: Upgrade", "Sec-WebSocket-Key: \(sampleKey)", "Sec-WebSocket-Version: 13"])
        XCTAssertEqual(command.environment, ProcessCommand.restrictedEnvironment)
        for forbidden in ["--insecure", "-k", "--location", "-L", "--cookie", "--cookie-jar", "--netrc", "--user", "--config", "--data", "--compressed"] {
            XCTAssertFalse(command.arguments.contains(forbidden), forbidden)
        }
        XCTAssertFalse(headerValues(command).contains { $0.lowercased().hasPrefix("host:") || $0.lowercased().contains("authorization:") || $0.lowercased().contains("cookie:") })
    }
    func testEveryAttemptGeneratesFreshCanonical16ByteNonce() throws {
        var keys = Set<String>(), markers = Set<String>()
        for _ in 0..<100 {
            let r = try WebSocketProbe.request(hostname: "example.com", ip: "1.1.1.1", settings: settings())
            let bytes = try XCTUnwrap(Data(base64Encoded: r.key)); XCTAssertEqual(bytes.count, 16)
            XCTAssertEqual(bytes.base64EncodedString(), r.key)
            XCTAssertTrue(keys.insert(r.key).inserted); XCTAssertTrue(markers.insert(r.metricsMarker).inserted)
        }
    }
    func testMalformedNonceAndUserInputAreRejectedBeforeLaunch() {
        for key in ["", "abc", sampleKey + "\r\nAuthorization: secret", Data(repeating: 1, count: 17).base64EncodedString()] {
            XCTAssertThrowsError(try WebSocketProbe.request(hostname: "example.com", ip: "1.1.1.1", settings: settings(), key: key))
        }
        XCTAssertThrowsError(try WebSocketProbe.request(hostname: "example.com\n--insecure", ip: "1.1.1.1", settings: settings()))
        var s = settings(); s.path = "/%0d%0aAuthorization:bad"
        XCTAssertThrowsError(try WebSocketProbe.request(hostname: "example.com", ip: "1.1.1.1", settings: s))
    }
    func testValidUpgradeIsHealthyWithHonestLayersAndDNSExcludedTiming() throws {
        let a = try attempt()
        XCTAssertEqual(a.webSocket, .passed); XCTAssertEqual(a.health, .healthy)
        XCTAssertEqual(a.tcp, .passed); XCTAssertEqual(a.tls, .passed); XCTAssertEqual(a.http, .passed)
        XCTAssertEqual(a.statusCode, 101); XCTAssertEqual(a.connectedIP, "1.1.1.1"); XCTAssertNil(a.error)
        XCTAssertEqual(a.firstByteMilliseconds ?? -1, 70, accuracy: 0.001)
    }
    func testValidUpgradeFollowedByIdleDeadlineDoesNotRequireBusinessData() throws {
        let a = try attempt(exit: 28)
        XCTAssertEqual(a.webSocket, .passed); XCTAssertEqual(a.health, .healthy); XCTAssertNil(a.error)
        let capped = try attempt(exit: 63)
        XCTAssertEqual(capped.webSocket, .passed); XCTAssertEqual(capped.health, .healthy); XCTAssertTrue(capped.bodyTruncated)
    }
    func testBareHTTP200And204NeverPassWebSocketEvenWhenConfiguredHealthy() throws {
        for status in [200, 204] {
            let a = try attempt(headers: headers(status: status, fields: []), status: status)
            XCTAssertEqual(a.http, .passed); XCTAssertEqual(a.statusCode, status)
            XCTAssertEqual(a.webSocket, .failed); XCTAssertEqual(a.health, .unexpectedStatus)
        }
    }
    func testHTTPDenialRedirectRateLimitAndOriginErrorsStayVisible() throws {
        let cases: [(Int, ServiceHealth)] = [(302, .redirect), (403, .denied), (429, .rateLimited), (521, .originError), (525, .originError)]
        for (status, health) in cases {
            let a = try attempt(headers: headers(status: status, fields: []), status: status)
            XCTAssertEqual(a.webSocket, .failed); XCTAssertEqual(a.health, health); XCTAssertEqual(a.http, .passed)
        }
        XCTAssertEqual(try attempt(headers: headers(status: 302, fields: []), status: 302).redirectHost, "other.example.net")
    }
    func testUnverifiedOrWrong101CannotBeHealthy() throws {
        let invalid: [[String]] = [
            ["Upgrade: websocket", "Connection: Upgrade"],
            ["Upgrade: websocket", "Connection: Upgrade", "Sec-WebSocket-Accept: wrong"],
            ["Upgrade: h2c", "Connection: Upgrade", "Sec-WebSocket-Accept: \(sampleAccept)"],
            ["Upgrade: websocket", "Connection: keep-alive", "Sec-WebSocket-Accept: \(sampleAccept)"],
            ["Upgrade: websocket", "Connection: not-upgrade", "Sec-WebSocket-Accept: \(sampleAccept)"],
            ["Upgrade: websocket", "Connection: Upgrade", "Sec-WebSocket-Accept: \(sampleAccept)", "Sec-WebSocket-Accept: \(sampleAccept)"]
        ]
        for fields in invalid {
            let a = try attempt(headers: headers(fields: fields))
            XCTAssertEqual(a.webSocket, .failed); XCTAssertNotEqual(a.health, .healthy); XCTAssertNotNil(a.error)
            XCTAssertEqual(a.tcp, .passed); XCTAssertEqual(a.tls, .passed); XCTAssertEqual(a.http, .passed)
        }
    }
    func testHeaderNamesTokensAndOWSAreCaseInsensitiveWhereRequired() throws {
        let a = try attempt(headers: headers(fields: ["uPgRaDe: WebSocket", "Connection: keep-alive", "cOnNeCtIoN: foo, uPgRaDe", "sec-websocket-accept:\t\(sampleAccept) \t"]))
        XCTAssertEqual(a.webSocket, .passed); XCTAssertEqual(a.health, .healthy)
    }
    func testUnsolicitedProtocolExtensionsAndMalformedHeadersFailClosed() throws {
        let required = ["Upgrade: websocket", "Connection: Upgrade", "Sec-WebSocket-Accept: \(sampleAccept)"]
        for extra in ["Sec-WebSocket-Protocol: vless", "Sec-WebSocket-Extensions: permessage-deflate", " folded: value", "Bad Header: value", "X-Test: bad\u{00}value"] {
            let a = try attempt(headers: headers(fields: required + [extra]))
            XCTAssertEqual(a.webSocket, .failed); XCTAssertNotEqual(a.health, .healthy)
        }
    }
    func testIncompleteOversizedAndAmbiguousHeaderDumpNeverPasses() throws {
        for dump in [headers().replacingOccurrences(of: "\r\n", with: "\n"), String(headers().dropLast(2)),
                     headers() + headers(), headers(status: 200, fields: []) + headers(),
                     headers(fields: ["X-Large: " + String(repeating: "x", count: 17000), "Upgrade: websocket", "Connection: Upgrade", "Sec-WebSocket-Accept: \(sampleAccept)"])] {
            let a = try attempt(headers: dump)
            XCTAssertEqual(a.webSocket, .failed); XCTAssertNotEqual(a.health, .healthy)
        }
    }
    func testInterimResponsesDoNotHideValidFinal101() throws {
        let dump = headers(status: 100, fields: []) + headers(status: 103, fields: ["Link: </style.css>; rel=preload"]) + headers()
        let a = try attempt(headers: dump)
        XCTAssertEqual(a.webSocket, .passed); XCTAssertEqual(a.health, .healthy)
    }
    func testCertificateIPAndTransportFailuresCannotUseForgedSuccessHeaders() throws {
        for a in [try attempt(exit: 60), try attempt(verify: 60), try attempt(ip: "8.8.8.8"),
                  try attempt(exit: 7), try attempt(exit: 35), try attempt(timedOut: true)] {
            XCTAssertNotEqual(a.webSocket, .passed); XCTAssertNotEqual(a.health, .healthy); XCTAssertNotNil(a.error)
        }
        XCTAssertEqual(try attempt(exit: 60).tls, .failed)
    }
    func testMetricMismatchMissingAndOutputTruncationCannotPass() throws {
        let request = try WebSocketProbe.request(hostname: "example.com", ip: "1.1.1.1", settings: settings(), key: sampleKey)
        var missing = try result(request); missing.stdout = Data(headers().utf8)
        var truncated = try result(request); truncated.stdoutTruncated = true
        var truncatedError = try result(request); truncatedError.stderrTruncated = true
        for r in [missing, truncated, truncatedError, try result(request, headers: headers(), status: 200)] {
            let a = WebSocketProbe.interpret(r, request: request, expectedIP: "1.1.1.1", settings: settings())
            XCTAssertNotEqual(a.webSocket, .passed); XCTAssertNotEqual(a.health, .healthy); XCTAssertNotNil(a.error)
        }
    }
    func testExplicitPlainWSHasNoTLSAndCurrentSystemPathIsNotPinned() throws {
        let s = settings(.http)
        let request = try WebSocketProbe.request(hostname: "example.com", ip: nil, settings: s, key: sampleKey)
        XCTAssertFalse(request.command.arguments.contains("--resolve")); XCTAssertEqual(value("--proto", request.command), "=http")
        let a = WebSocketProbe.interpret(try result(request, tls: 0), request: request, expectedIP: nil, settings: s)
        XCTAssertEqual(a.webSocket, .passed); XCTAssertEqual(a.tls, .notApplicable); XCTAssertEqual(a.health, .healthy)
    }
    func testConnectivityProbeDispatchesWebSocketAndKeepsHTTPModeSeparate() async throws {
        let probe = ConnectivityProbe(execute: { command in
            guard let writeIndex = command.arguments.firstIndex(of: "--write-out") else { throw EdgeSwitchError.invalid("fixture write-out missing") }
            let writeOut = command.arguments[writeIndex + 1]
            if command.arguments.contains("--dump-header") {
                let header = try XCTUnwrap(command.arguments.first { $0.hasPrefix("Sec-WebSocket-Key: ") })
                let key = String(header.dropFirst("Sec-WebSocket-Key: ".count))
                let dump = "HTTP/1.1 101 Fixture\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: \(WebSocketProbe.expectedAccept(for: key))\r\n\r\n"
                let marker = String(writeOut.dropLast("%{json}\n".count))
                let json = "{\"remote_ip\":\"1.1.1.1\",\"http_code\":101,\"time_namelookup\":0,\"time_connect\":0.01,\"time_appconnect\":0.02,\"time_starttransfer\":0.03,\"ssl_verify_result\":0}"
                return ProcessResult(exitCode: 28, stdout: Data((dump + marker + json).utf8), stderr: Data())
            }
            return ProcessResult(exitCode: 0, stdout: Data("{\"remote_ip\":\"1.1.1.1\",\"http_code\":200,\"time_namelookup\":0,\"time_connect\":0.01,\"time_appconnect\":0.02,\"time_starttransfer\":0.03,\"ssl_verify_result\":0}".utf8), stderr: Data())
        })
        let ws = try await probe.probe(hostname: "example.com", ip: "1.1.1.1", settings: settings())
        XCTAssertEqual(ws.webSocket, .passed); XCTAssertEqual(ws.health, .healthy); XCTAssertEqual(ws.statusCode, 101)
        let http = try await probe.probe(hostname: "example.com", ip: "1.1.1.1", settings: ProbeSettings())
        XCTAssertNil(http.webSocket); XCTAssertEqual(http.health, .healthy); XCTAssertEqual(http.statusCode, 200)
    }
    func testCancelledWebSocketProbeDoesNotLaunchOrReturnFakeCompletion() async throws {
        let calls = WebSocketCallRecorder()
        let probe = WebSocketProbe(execute: { _ in
            await calls.record("unexpected launch")
            return ProcessResult(exitCode: 0, stdout: Data(), stderr: Data())
        })
        let s = settings()
        let task = Task {
            while !Task.isCancelled { await Task.yield() }
            return try await probe.probe(hostname: "example.com", ip: "1.1.1.1", settings: s)
        }
        task.cancel()
        do { _ = try await task.value; XCTFail("Expected cancellation") } catch is CancellationError {}
        let values = await calls.values; XCTAssertTrue(values.isEmpty)
    }
    func testBatchTrialsUseDistinctChallengesAndRequireVerifiedWebSocket() async throws {
        let calls = WebSocketCallRecorder()
        let probe = ConnectivityProbe(execute: { command in
            let key = try XCTUnwrap(command.arguments.first { $0.hasPrefix("Sec-WebSocket-Key: ") }).dropFirst("Sec-WebSocket-Key: ".count)
            await calls.record(String(key))
            let writeIndex = try XCTUnwrap(command.arguments.firstIndex(of: "--write-out"))
            let marker = String(command.arguments[writeIndex + 1].dropLast("%{json}\n".count))
            let dump = "HTTP/1.1 101 Fixture\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: \(WebSocketProbe.expectedAccept(for: String(key)))\r\n\r\n"
            let json = "{\"remote_ip\":\"1.1.1.1\",\"http_code\":101,\"time_namelookup\":0,\"time_connect\":0.01,\"time_appconnect\":0.02,\"time_starttransfer\":0.03,\"ssl_verify_result\":0}"
            return ProcessResult(exitCode: 28, stdout: Data((dump + marker + json).utf8), stderr: Data())
        })
        let summaries = try await probe.probeAll(hostname: "example.com", candidates: [Candidate(ip: "1.1.1.1")], settings: settings(), networkID: UUID()) { _, _ in }
        let attempts = try XCTUnwrap(summaries["1.1.1.1"]).attempts
        XCTAssertEqual(attempts.count, 3); XCTAssertTrue(attempts.allSatisfy { $0.webSocket == .passed && $0.health == .healthy })
        let values = await calls.values; XCTAssertEqual(values.count, 3); XCTAssertEqual(Set(values).count, 3)
    }
    private func localRequest(port: Int) throws -> (WebSocketRequest, ProbeSettings) {
        var s = settings(.http); s.port = port; s.path = "/edge/ws?ed=2048"
        XCTAssertThrowsError(try WebSocketProbe.request(hostname: "example.com", ip: "127.0.0.1", settings: s))
        var request = try WebSocketProbe.request(hostname: "example.com", ip: "1.1.1.1", settings: s)
        // Loopback is permitted only in this internal test fixture. The public candidate
        // boundary above still rejects it; nothing maps this hostname in the real hosts file.
        let resolve = try XCTUnwrap(request.command.arguments.firstIndex(of: "--resolve"))
        request.command.arguments[resolve + 1] = "example.com:\(port):127.0.0.1"
        let maxTime = try XCTUnwrap(request.command.arguments.firstIndex(of: "--max-time"))
        request.command.arguments[maxTime + 1] = "0.2"
        return (request, s)
    }
    func testRealCurlIsolatedWSOpeningSurvivesIdleAndRetainsDomainHost() async throws {
        let fixture = try LocalWebSocketFixture(.idle); defer { fixture.close() }
        let (request, s) = try localRequest(port: fixture.port)
        let result = try await BoundedProcess().run(request.command, stdoutLimit: 28_672, stderrLimit: 4096, deadline: 1)
        XCTAssertEqual(result.exitCode, 28); XCTAssertFalse(result.timedOut)
        XCTAssertFalse(result.stdoutTruncated); XCTAssertFalse(result.stderrTruncated)
        let a = WebSocketProbe.interpret(result, request: request, expectedIP: "127.0.0.1", settings: s)
        XCTAssertEqual(a.webSocket, .passed); XCTAssertEqual(a.health, .healthy); XCTAssertEqual(a.statusCode, 101)
        XCTAssertEqual(a.tls, .notApplicable); XCTAssertEqual(a.connectedIP, "127.0.0.1")
        let observed = fixture.observation
        XCTAssertEqual(observed.target, "/edge/ws?ed=2048"); XCTAssertEqual(observed.host, "example.com:\(fixture.port)")
        XCTAssertEqual(observed.key, request.key)
        XCTAssertEqual(kill(result.processID, 0), -1); XCTAssertEqual(errno, ESRCH)
    }
    func testRealCurlCannotTreatUnverified101AsHealthy() async throws {
        let fixture = try LocalWebSocketFixture(.wrongAccept); defer { fixture.close() }
        let (request, s) = try localRequest(port: fixture.port)
        let result = try await BoundedProcess().run(request.command, stdoutLimit: 28_672, stderrLimit: 4096, deadline: 1)
        let a = WebSocketProbe.interpret(result, request: request, expectedIP: "127.0.0.1", settings: s)
        XCTAssertEqual(a.http, .passed); XCTAssertEqual(a.statusCode, 101)
        XCTAssertEqual(a.webSocket, .failed); XCTAssertNotEqual(a.health, .healthy)
        XCTAssertEqual(kill(result.processID, 0), -1)
    }
    func testRealCurlDiscardsAndCapsPostUpgradeBytes() async throws {
        let fixture = try LocalWebSocketFixture(.frames); defer { fixture.close() }
        let (request, s) = try localRequest(port: fixture.port)
        let result = try await BoundedProcess().run(request.command, stdoutLimit: 28_672, stderrLimit: 4096, deadline: 1)
        XCTAssertEqual(result.exitCode, 63)
        XCTAssertNil(result.stdout.range(of: Data("PRIVATE_BODY_FIXTURE".utf8)))
        let a = WebSocketProbe.interpret(result, request: request, expectedIP: "127.0.0.1", settings: s)
        XCTAssertEqual(a.webSocket, .passed); XCTAssertEqual(a.health, .healthy); XCTAssertTrue(a.bodyTruncated)
        XCTAssertEqual(kill(result.processID, 0), -1)
    }
    func testRealCurlCancellationDuringIdleUpgradeReapsBeforeReturning() async throws {
        let fixture = try LocalWebSocketFixture(.idle); defer { fixture.close() }
        let (request, _) = try localRequest(port: fixture.port)
        let task = Task { try await BoundedProcess().run(request.command, stdoutLimit: 28_672, stderrLimit: 4096, deadline: 1) }
        for _ in 0..<100 {
            if fixture.observation.key != nil { break }
            try await Task.sleep(nanoseconds: 1_000_000)
        }
        XCTAssertNotNil(fixture.observation.key)
        task.cancel()
        do { _ = try await task.value; XCTFail("Expected cancellation") } catch is CancellationError {}
        // EOF is observed by the isolated peer once the child has actually exited.
        for _ in 0..<100 {
            if fixture.observation.peerClosed { break }
            try await Task.sleep(nanoseconds: 1_000_000)
        }
        XCTAssertTrue(fixture.observation.peerClosed)
    }
}

private actor WebSocketCallRecorder {
    var values: [String] = []
    func record(_ value: String) { values.append(value) }
}

/// No external network, credentials, certificate generation or hosts writes. This small
/// TCP peer exists only while a test is running, listens only on loopback, and owns its FDs.
private final class LocalWebSocketFixture: @unchecked Sendable {
    enum Mode { case idle, wrongAccept, frames }
    struct Observation { var target: String?; var host: String?; var key: String?; var peerClosed = false }
    let port: Int
    private let listener: Int32
    private let lock = NSLock(), done = DispatchSemaphore(value: 0)
    private var client: Int32 = -1, cancelled = false, observed = Observation()
    var observation: Observation { lock.lock(); defer { lock.unlock() }; return observed }
    init(_ mode: Mode) throws {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { throw EdgeSwitchError.io("fixture socket") }
        listener = fd
        var address = sockaddr_in(); address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET); address.sin_addr.s_addr = inet_addr("127.0.0.1")
        let bound = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        guard bound == 0, listen(fd, 1) == 0 else { Darwin.close(fd); throw EdgeSwitchError.io("fixture bind") }
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        let readPort = withUnsafeMutablePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &length) }
        }
        guard readPort == 0 else { Darwin.close(fd); throw EdgeSwitchError.io("fixture port") }
        port = Int(UInt16(bigEndian: address.sin_port))
        DispatchQueue(label: "EdgeSwitch.tests.websocket.\(port)").async { self.serve(mode) }
    }
    func close() {
        lock.lock(); cancelled = true
        _ = shutdown(listener, SHUT_RDWR)
        if client >= 0 { _ = shutdown(client, SHUT_RDWR) }
        lock.unlock()
        _ = done.wait(timeout: .now() + 3)
    }
    private var isCancelled: Bool { lock.lock(); defer { lock.unlock() }; return cancelled }
    private func readable(_ fd: Int32, milliseconds: Int32 = 50) -> Bool {
        var event = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        return poll(&event, 1, milliseconds) > 0 && event.revents & Int16(POLLIN | POLLHUP) != 0
    }
    private func serve(_ mode: Mode) {
        defer { Darwin.close(listener); done.signal() }
        var ready = false
        for _ in 0..<40 {
            if isCancelled { return }
            if readable(listener) { ready = true; break }
        }
        guard ready, !isCancelled else { return }
        let fd = accept(listener, nil, nil)
        guard fd >= 0 else { return }
        lock.lock(); client = fd; lock.unlock()
        defer { lock.lock(); client = -1; Darwin.close(fd); lock.unlock() }
        var one: Int32 = 1, timeout = timeval(tv_sec: 0, tv_usec: 500_000)
        _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        _ = setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        var request = Data(), buffer = [UInt8](repeating: 0, count: 4096)
        for _ in 0..<30 {
            if isCancelled { return }
            guard readable(fd) else { continue }
            let count = recv(fd, &buffer, 4096, 0)
            guard count > 0, request.count + count <= 8192 else { return }
            request.append(contentsOf: buffer.prefix(count))
            if request.range(of: Data("\r\n\r\n".utf8)) != nil { break }
        }
        guard let text = String(data: request, encoding: .utf8), request.range(of: Data("\r\n\r\n".utf8)) != nil else { return }
        let lines = text.components(separatedBy: "\r\n")
        func header(_ name: String) -> String? {
            lines.first { $0.lowercased().hasPrefix(name.lowercased() + ":") }.map { String($0.dropFirst(name.count + 1)).trimmingCharacters(in: .whitespaces) }
        }
        guard let key = header("Sec-WebSocket-Key") else { return }
        lock.lock(); observed.key = key; observed.host = header("Host")
        observed.target = lines.first?.split(separator: " ").dropFirst().first.map(String.init); lock.unlock()
        let acceptValue = mode == .wrongAccept ? "not-a-matching-challenge" : Data(Insecure.SHA1.hash(data: Data((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").utf8))).base64EncodedString()
        var response = Data("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: \(acceptValue)\r\n\r\n".utf8)
        if mode == .frames {
            // An unsolicited, unmasked 4 KiB binary WebSocket frame. No product payload
            // needs to be inspected; curl must discard and bound the post-upgrade bytes.
            response.append(contentsOf: [0x82, 126, 0x10, 0x00])
            response.append(Data(("PRIVATE_BODY_FIXTURE" + String(repeating: "x", count: 4096 - "PRIVATE_BODY_FIXTURE".count)).utf8))
        }
        var offset = 0
        while offset < response.count, !isCancelled {
            let count = response.withUnsafeBytes { bytes in send(fd, bytes.baseAddress!.advanced(by: offset), response.count - offset, 0) }
            guard count > 0 else { lock.lock(); observed.peerClosed = true; lock.unlock(); return }; offset += count
        }
        for _ in 0..<20 {
            if isCancelled { return }
            if readable(fd) {
                let count = recv(fd, &buffer, 4096, 0)
                if count <= 0 { lock.lock(); observed.peerClosed = true; lock.unlock(); return }
            }
        }
    }
}
