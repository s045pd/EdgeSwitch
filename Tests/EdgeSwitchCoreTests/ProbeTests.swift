import XCTest
import Foundation
import Darwin
@testable import EdgeSwitchCore

final class ProbeTests: XCTestCase {
    private func metrics(ip: String = "1.1.1.1", status: Int = 200, dns: Double = 0.002,
                         tcp: Double = 0.012, tls: Double = 0.042, firstByte: Double = 0.072,
                         verify: Int = 0, redirect: String = "") throws -> Data {
        try JSONSerialization.data(withJSONObject: ["remote_ip": ip, "http_code": status,
            "time_namelookup": dns, "time_connect": tcp, "time_appconnect": tls,
            "time_starttransfer": firstByte, "ssl_verify_result": verify, "redirect_url": redirect])
    }
    private func outcome(exit: Int32 = 0, status: Int = 200, ip: String = "1.1.1.1",
                         tls: Double = 0.042, verify: Int = 0, redirect: String = "",
                         scheme: ProbeScheme = .https, timedOut: Bool = false) throws -> ProbeAttempt {
        var settings = ProbeSettings(); settings.scheme = scheme
        return ConnectivityProbe.interpret(ProcessResult(exitCode: exit,
            stdout: try metrics(ip: ip, status: status, tls: tls, verify: verify, redirect: redirect),
            stderr: Data(), timedOut: timedOut), expectedIP: "1.1.1.1", settings: settings)
    }

    func testCurlHasFirstDisableConfigAndSafeEnvironment() throws {
        let c = try ConnectivityProbe.command(hostname: "EXAMPLE.COM.", ip: "1.1.1.1", settings: ProbeSettings())
        XCTAssertEqual(c.executable, "/usr/bin/curl")
        XCTAssertEqual(c.arguments.first, "-q")
        XCTAssertTrue(c.arguments.contains("--http1.1"))
        XCTAssertTrue(c.arguments.contains("--globoff"))
        XCTAssertTrue(c.arguments.contains("--disallow-username-in-url"))
        XCTAssertEqual(value("--proxy", c), "")
        XCTAssertEqual(value("--noproxy", c), "*")
        XCTAssertEqual(value("--resolve", c), "example.com:443:1.1.1.1")
        XCTAssertEqual(value("--url", c), "https://example.com:443/")
        XCTAssertEqual(value("--request", c), "GET")
        XCTAssertEqual(value("--max-filesize", c), "65536")
        XCTAssertEqual(value("--output", c), "/dev/null")
        XCTAssertEqual(value("--connect-timeout", c), "3")
        XCTAssertEqual(value("--max-time", c), "10")
        for bad in ["-k", "--insecure", "--location", "-L", "--cookie", "--netrc", "--user", "--config"] {
            XCTAssertFalse(c.arguments.contains(bad), bad)
        }
        XCTAssertEqual(c.environment, ProcessCommand.restrictedEnvironment)
        XCTAssertNil(c.environment["HTTPS_PROXY"])
        XCTAssertNil(c.environment["CURL_CA_BUNDLE"])
        XCTAssertEqual(c.environment["HOME"], "/var/empty")
    }
    private func value(_ key: String, _ c: ProcessCommand) -> String? {
        guard let i = c.arguments.firstIndex(of: key), i + 1 < c.arguments.count else { return nil }
        return c.arguments[i + 1]
    }
    func testIPv6ResolveIsBracketedAndCurrentPathIsNotFixed() throws {
        let c = try ConnectivityProbe.command(hostname: "example.com", ip: "2606:4700:4700::1111", settings: ProbeSettings())
        XCTAssertEqual(value("--resolve", c), "example.com:443:[2606:4700:4700::1111]")
        let current = try ConnectivityProbe.command(hostname: "example.com", ip: nil, settings: ProbeSettings())
        XCTAssertFalse(current.arguments.contains("--resolve"))
    }
    func testCommandRejectsInjectionBeforeLaunch() {
        XCTAssertThrowsError(try ConnectivityProbe.command(hostname: "example.com\n--insecure", ip: "1.1.1.1", settings: ProbeSettings()))
        XCTAssertThrowsError(try ConnectivityProbe.command(hostname: "example.com", ip: "1.1.1.1 --insecure", settings: ProbeSettings()))
        var s = ProbeSettings(); s.path = "/%0d%0aX-Test:bad"
        XCTAssertThrowsError(try ConnectivityProbe.command(hostname: "example.com", ip: "1.1.1.1", settings: s))
    }
    func testHealthyLayersSubtractDNSAndReportHonestTimings() throws {
        let a = try outcome()
        XCTAssertEqual(a.tcp, .passed); XCTAssertEqual(a.tls, .passed); XCTAssertEqual(a.http, .passed)
        XCTAssertEqual(a.health, .healthy); XCTAssertEqual(a.connectedIP, "1.1.1.1")
        XCTAssertEqual(try XCTUnwrap(a.tcpMilliseconds), 10, accuracy: 0.001)
        XCTAssertEqual(try XCTUnwrap(a.tlsMilliseconds), 30, accuracy: 0.001)
        XCTAssertEqual(try XCTUnwrap(a.firstByteMilliseconds), 70, accuracy: 0.001)
        XCTAssertEqual(try outcome(status: 204).health, .healthy)
    }
    func testTLSMismatchIsNotHealthyEvenWhenVerifyMetricDefaultsZero() throws {
        let a = try outcome(exit: 60, status: 0, tls: 0)
        XCTAssertEqual(a.tcp, .passed); XCTAssertEqual(a.tls, .failed)
        XCTAssertEqual(a.http, .unavailable); XCTAssertEqual(a.health, .unreachable)
        XCTAssertNil(a.tlsMilliseconds); XCTAssertNotNil(a.error)
    }
    func testFailedCertificateVerificationCannotPassWithHTTP200() throws {
        let a = try outcome(status: 200, verify: 60)
        XCTAssertEqual(a.tls, .failed); XCTAssertNotEqual(a.health, .healthy)
    }
    func testTimeoutAndMissingMetricsAreNotInvented() throws {
        let data = try metrics(ip: "", status: 0, dns: 0, tcp: 0, tls: 0, firstByte: 0)
        let a = ConnectivityProbe.interpret(ProcessResult(exitCode: 28, stdout: data, stderr: Data(), timedOut: true), expectedIP: "1.1.1.1", settings: ProbeSettings())
        XCTAssertEqual(a.tcp, .failed); XCTAssertEqual(a.tls, .unavailable); XCTAssertEqual(a.http, .unavailable)
        XCTAssertNil(a.tcpMilliseconds); XCTAssertNil(a.tlsMilliseconds); XCTAssertNil(a.firstByteMilliseconds)
        XCTAssertEqual(a.health, .unreachable); XCTAssertTrue(a.error?.contains("超时") ?? false)
    }
    func testDenialRateLimitAndOriginStatusesAreReachableNotHealthy() throws {
        XCTAssertEqual(try outcome(status: 403).health, .denied)
        XCTAssertEqual(try outcome(status: 429).health, .rateLimited)
        for status in [521, 522, 523, 524, 525, 526] {
            let a = try outcome(status: status)
            XCTAssertEqual(a.health, .originError); XCTAssertEqual(a.tcp, .passed)
            XCTAssertEqual(a.tls, .passed); XCTAssertEqual(a.http, .passed)
        }
        XCTAssertEqual(try outcome(status: 405).health, .unexpectedStatus)
    }
    func testRedirectReportsDestinationButDoesNotFollow() throws {
        let a = try outcome(status: 302, redirect: "https://different.example.net/login")
        XCTAssertEqual(a.health, .redirect); XCTAssertEqual(a.redirectHost, "different.example.net")
    }
    func testIntentionalBodyTruncationIsNotNetworkFailure() throws {
        let a = try outcome(exit: 63, status: 200)
        XCTAssertEqual(a.health, .healthy); XCTAssertTrue(a.bodyTruncated)
        XCTAssertEqual(a.http, .passed)
        let unavailable = try outcome(exit: 63, status: 0)
        XCTAssertNotEqual(unavailable.health, .healthy)
    }
    func testWrongConnectedIPAndBrokenMetadataCannotBeHealthy() throws {
        let a = try outcome(ip: "8.8.8.8")
        XCTAssertNotEqual(a.health, .healthy); XCTAssertTrue(a.error?.contains("连接地址") ?? false)
        let bad = ConnectivityProbe.interpret(ProcessResult(exitCode: 0, stdout: Data("not JSON".utf8), stderr: Data()), expectedIP: "1.1.1.1", settings: ProbeSettings())
        XCTAssertNotEqual(bad.health, .healthy); XCTAssertNotNil(bad.error)
    }
    func testHTTPModeExplicitlyHasNoTLSValidation() throws {
        let a = try outcome(scheme: .http)
        XCTAssertEqual(a.health, .healthy); XCTAssertEqual(a.tls, .notApplicable); XCTAssertNil(a.tlsMilliseconds)
    }
    func testRankerRequiresHealthyTLSAndFreshnessThenReliabilityThenMedian() {
        let network = UUID()
        func candidate(_ ip: String, healthy: Int, count: Int, latency: Double, stale: Bool = false, tls: LayerState = .passed) -> Candidate {
            var c = Candidate(ip: ip)
            c.result = ProbeSummary(attempts: (0..<count).map { i in
                var a = ProbeAttempt(); a.health = i < healthy ? .healthy : .unreachable
                a.tcp = .passed; a.tls = tls; a.http = .passed
                a.firstByteMilliseconds = latency; a.tcpMilliseconds = latency / 2; return a
            }, networkID: network, stale: stale); return c
        }
        let reliable = candidate("1.1.1.1", healthy: 3, count: 3, latency: 100)
        let fast = candidate("8.8.8.8", healthy: 1, count: 3, latency: 1)
        let stale = candidate("9.9.9.9", healthy: 3, count: 3, latency: 0, stale: true)
        let invalidTLS = candidate("8.8.4.4", healthy: 3, count: 3, latency: 0, tls: .failed)
        XCTAssertEqual(CandidateRanker.recommended(from: [fast, stale, invalidTLS, reliable], scheme: .https)?.ip, reliable.ip)
        let fasterReliable = candidate("1.0.0.1", healthy: 3, count: 3, latency: 20)
        XCTAssertEqual(CandidateRanker.recommended(from: [reliable, fasterReliable], scheme: .https)?.ip, fasterReliable.ip)
        XCTAssertNil(CandidateRanker.recommended(from: [stale, invalidTLS], scheme: .https))
        var httpOnly = candidate("1.0.0.1", healthy: 3, count: 3, latency: 20, tls: .notApplicable)
        XCTAssertNil(CandidateRanker.recommended(from: [httpOnly], scheme: .https))
        XCTAssertEqual(CandidateRanker.recommended(from: [httpOnly], scheme: .http)?.ip, httpOnly.ip)
        httpOnly.result?.stale = true
        XCTAssertNil(CandidateRanker.recommended(from: [httpOnly], scheme: .http))
    }
    func testBoundedOutputTerminatesAndReapsChild() async throws {
        let r = try await BoundedProcess().run(ProcessCommand(executable: "/usr/bin/yes", arguments: []), stdoutLimit: 1024, stderrLimit: 1024, deadline: 2)
        XCTAssertEqual(r.stdout.count, 1024); XCTAssertTrue(r.stdoutTruncated)
        XCTAssertEqual(kill(r.processID, 0), -1); XCTAssertEqual(errno, ESRCH)
    }
    func testDeadlineReapsSleepingChild() async throws {
        let r = try await BoundedProcess().run(ProcessCommand(executable: "/bin/sleep", arguments: ["20"]), stdoutLimit: 1024, stderrLimit: 1024, deadline: 0.05)
        XCTAssertTrue(r.timedOut); XCTAssertEqual(kill(r.processID, 0), -1); XCTAssertEqual(errno, ESRCH)
    }
    func testStderrSaturationIsBoundedAndReaped() async throws {
        let c = ProcessCommand(executable: "/bin/sh", arguments: ["-c", "exec /usr/bin/yes errors >&2"])
        let r = try await BoundedProcess().run(c, stdoutLimit: 512, stderrLimit: 768, deadline: 2)
        XCTAssertEqual(r.stderr.count, 768); XCTAssertTrue(r.stderrTruncated)
        XCTAssertEqual(kill(r.processID, 0), -1)
    }
    func testCancellationBeforeLaunchReturnsCancellation() async throws {
        let task = Task {
            try await Task.sleep(nanoseconds: 50_000_000)
            return try await BoundedProcess().run(ProcessCommand(executable: "/bin/sleep", arguments: ["20"]), stdoutLimit: 1024, stderrLimit: 1024, deadline: 2)
        }
        task.cancel()
        do { _ = try await task.value; XCTFail("Expected cancellation") } catch is CancellationError {} catch { XCTFail("Unexpected error \(error)") }
    }
    func testCancellationAfterLaunchReapsChild() async throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        let pidFile = folder.appendingPathComponent("pid")
        let c = ProcessCommand(executable: "/bin/sh", arguments: ["-c", "echo $$ > \"$1\"; exec /bin/sleep 20", "test", pidFile.path])
        // Positional path is quoted in the shell test fixture; production never invokes a shell.
        let task = Task { try await BoundedProcess().run(c, stdoutLimit: 1024, stderrLimit: 1024, deadline: 2) }
        for _ in 0..<100 {
            if FileManager.default.fileExists(atPath: pidFile.path) { break }
            try await Task.sleep(nanoseconds: 5_000_000)
        }
        task.cancel()
        do { _ = try await task.value; XCTFail("Expected cancellation") } catch is CancellationError {} catch { XCTFail("Unexpected error \(error)") }
        let pid = try XCTUnwrap(Int32(String(contentsOf: pidFile).trimmingCharacters(in: .whitespacesAndNewlines)))
        XCTAssertEqual(kill(pid, 0), -1); XCTAssertEqual(errno, ESRCH)
    }
    func testFixedCacheCommandsWhitelistAndSuccessfulMockRun() async {
        let commands = DNSCacheCommands.commands
        XCTAssertEqual(commands.map(\.executable), ["/usr/bin/dscacheutil", "/usr/bin/killall"])
        XCTAssertEqual(commands.map(\.arguments), [["-flushcache"], ["-HUP", "mDNSResponder"]])
        for command in commands { XCTAssertEqual(command.environment, ProcessCommand.restrictedEnvironment) }
        let recorder = CommandRecorder()
        let result = await DNSCacheCommands.run { command in
            await recorder.record(command.executable)
            return ProcessResult(exitCode: 0, stdout: Data(), stderr: Data())
        }
        XCTAssertTrue(result.succeeded)
        let executed = await recorder.values
        XCTAssertEqual(executed, commands.map(\.executable))
    }
    func testFixedCacheCommandsFailureIsNotReportedAsSuccess() async {
        let result = await DNSCacheCommands.run { _ in ProcessResult(exitCode: 1, stdout: Data(), stderr: Data()) }
        XCTAssertFalse(result.succeeded); XCTAssertFalse(result.detail.isEmpty)
    }
    func testMissingDNSMetricDoesNotInventDNSExcludedTimes() throws {
        let raw = try JSONSerialization.data(withJSONObject: ["remote_ip": "1.1.1.1", "http_code": 200,
            "time_connect": 0.020, "time_appconnect": 0.030, "time_starttransfer": 0.050, "ssl_verify_result": 0])
        let a = ConnectivityProbe.interpret(ProcessResult(exitCode: 0, stdout: raw, stderr: Data()), expectedIP: "1.1.1.1", settings: ProbeSettings())
        XCTAssertEqual(a.tcp, .passed); XCTAssertEqual(a.tls, .passed)
        XCTAssertNil(a.tcpMilliseconds); XCTAssertNil(a.firstByteMilliseconds)
        XCTAssertEqual(try XCTUnwrap(a.tlsMilliseconds), 10, accuracy: 0.001)
    }
    func testProbeAllBoundsConcurrencyAttemptsAndReportsCompleteProgress() async throws {
        let result = ProcessResult(exitCode: 0, stdout: try metrics(), stderr: Data())
        let counter = ProbeCounter()
        let progress = ProgressRecorder()
        let probe = ConnectivityProbe(execute: { _ in try await counter.perform(result) })
        let network = UUID()
        let summaries = try await probe.probeAll(hostname: "example.com", candidates: [Candidate(ip: "1.1.1.1"), Candidate(ip: "8.8.8.8"), Candidate(ip: "1.1.1.1")], settings: ProbeSettings(), networkID: network) { done, total in progress.record(done, total) }
        XCTAssertEqual(Set(summaries.keys), ["1.1.1.1", "8.8.8.8"])
        for summary in summaries.values { XCTAssertEqual(summary.attempts.count, 3); XCTAssertEqual(summary.networkID, network) }
        let counts = await counter.snapshot()
        XCTAssertEqual(counts.started, 6); XCTAssertEqual(counts.finished, 6)
        XCTAssertEqual(counts.active, 0); XCTAssertLessThanOrEqual(counts.peak, 4)
        XCTAssertEqual(progress.samples.map(\.0), Array(0...6))
        XCTAssertTrue(progress.samples.allSatisfy { $0.1 == 6 })
    }
    func testProbeAllCancellationWaitsForAllActiveChildrenAndStopsScheduling() async throws {
        let result = ProcessResult(exitCode: 0, stdout: try metrics(), stderr: Data())
        let counter = ProbeCounter(delay: 5_000_000_000)
        let probe = ConnectivityProbe(execute: { _ in try await counter.perform(result) })
        let task = Task { try await probe.probeAll(hostname: "example.com", candidates: [Candidate(ip: "1.1.1.1"), Candidate(ip: "8.8.8.8"), Candidate(ip: "9.9.9.9"), Candidate(ip: "1.0.0.1")], settings: ProbeSettings(), networkID: UUID()) { _, _ in } }
        for _ in 0..<100 {
            if await counter.snapshot().started == 4 { break }
            try await Task.sleep(nanoseconds: 1_000_000)
        }
        task.cancel()
        do { _ = try await task.value; XCTFail("Expected cancellation") } catch is CancellationError {} catch { XCTFail("Unexpected error \(error)") }
        let counts = await counter.snapshot()
        XCTAssertLessThanOrEqual(counts.started, 4); XCTAssertEqual(counts.finished, counts.started); XCTAssertEqual(counts.active, 0)
    }
    func testAlreadyCancelledRunnerNeverStartsExecutable() async throws {
        let pidFile = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: pidFile) }
        let task = Task {
            withUnsafeCurrentTask { $0?.cancel() }
            return try await BoundedProcess().run(ProcessCommand(executable: "/bin/sh", arguments: ["-c", "echo $$ > \"$1\"", "test", pidFile.path]), stdoutLimit: 1024, stderrLimit: 1024, deadline: 1)
        }
        do { _ = try await task.value; XCTFail("Expected cancellation") } catch is CancellationError {} catch { XCTFail("Unexpected error \(error)") }
        XCTAssertFalse(FileManager.default.fileExists(atPath: pidFile.path))
    }
    func testLaunchCancellationRaceNeverLeavesChild() async throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        for i in 0..<20 {
            let pidFile = folder.appendingPathComponent("pid-\(i)")
            let task = Task { try await BoundedProcess().run(ProcessCommand(executable: "/bin/sh", arguments: ["-c", "echo $$ > \"$1\"; exec /bin/sleep 20", "test", pidFile.path]), stdoutLimit: 1024, stderrLimit: 1024, deadline: 1) }
            if i % 2 == 0 { await Task.yield() }
            task.cancel()
            do { _ = try await task.value; XCTFail("Expected cancellation") } catch is CancellationError {} catch { XCTFail("Unexpected error \(error)") }
            if let value = try? String(contentsOf: pidFile), let pid = Int32(value.trimmingCharacters(in: .whitespacesAndNewlines)) { XCTAssertEqual(kill(pid, 0), -1) }
        }
    }
    func testTermIgnoringChildIsEscalatedAndReaped() async throws {
        let started = Date()
        let result = try await BoundedProcess().run(ProcessCommand(executable: "/bin/sh", arguments: ["-c", "trap '' TERM; exec /bin/sleep 20"]), stdoutLimit: 1024, stderrLimit: 1024, deadline: 0.05)
        XCTAssertTrue(result.timedOut); XCTAssertEqual(result.exitCode, SIGKILL)
        XCTAssertGreaterThanOrEqual(Date().timeIntervalSince(started), 0.25)
        XCTAssertLessThan(Date().timeIntervalSince(started), 2)
        XCTAssertEqual(kill(result.processID, 0), -1)
    }
    func testDeadlineCancellationRaceStillReapsChild() async throws {
        for _ in 0..<10 {
            let task = Task { try await BoundedProcess().run(ProcessCommand(executable: "/bin/sleep", arguments: ["20"]), stdoutLimit: 1024, stderrLimit: 1024, deadline: 0.01) }
            try await Task.sleep(nanoseconds: 10_000_000)
            task.cancel()
            do {
                let r = try await task.value
                XCTAssertTrue(r.timedOut); XCTAssertEqual(kill(r.processID, 0), -1)
            } catch is CancellationError {} catch { XCTFail("Unexpected error \(error)") }
        }
    }
    func testCurlCapabilityGateRequiresStreamingBodyLimitAndTLS() {
        let supported = "curl 8.7.1 (test) libcurl/8.7.1\nProtocols: http https\nFeatures: SSL IPv6 AsynchDNS\n"
        XCTAssertNoThrow(try CurlCapabilities.validateOutput(Data(supported.utf8)))
        XCTAssertNoThrow(try CurlCapabilities.validateOutput(Data(supported.replacingOccurrences(of: "8.7.1", with: "9.0.0").utf8)))
        for unsupported in [supported.replacingOccurrences(of: "8.7.1", with: "8.3.0"),
                            supported.replacingOccurrences(of: "SSL", with: ""),
                            supported.replacingOccurrences(of: "http https", with: "http"), "garbage"] {
            XCTAssertThrowsError(try CurlCapabilities.validateOutput(Data(unsupported.utf8)))
        }
    }
    func testEverySafeCurlFlagIsAcceptedWithoutAnyNetworkRequest() async throws {
        // --version exits during option parsing. There is deliberately no URL in this command.
        let command = ProcessCommand(executable: "/usr/bin/curl", arguments: ConnectivityProbe.safeArguments() + ["--version"])
        let result = try await BoundedProcess().run(command, stdoutLimit: 8192, stderrLimit: 4096, deadline: 2)
        XCTAssertEqual(result.exitCode, 0, String(decoding: result.stderr, as: UTF8.self))
        XCTAssertFalse(result.stdoutTruncated); XCTAssertFalse(result.stderrTruncated)
    }
    func testTLSStageTimeoutIsNotMisreportedAsCertificateMismatch() throws {
        let a = try outcome(exit: 28, status: 0, tls: 0, verify: -9806)
        XCTAssertEqual(a.tcp, .passed); XCTAssertEqual(a.tls, .failed)
        XCTAssertEqual(a.http, .unavailable); XCTAssertTrue(a.error?.contains("超时") ?? false)
        XCTAssertFalse(a.error?.contains("域名验证失败") ?? false)
    }
    func testProbeAllUsesSequentialTrialsPerCandidate() async throws {
        let raw = ProcessResult(exitCode: 0, stdout: try metrics(), stderr: Data())
        let counter = ProbeCounter()
        let probe = ConnectivityProbe(execute: { command in
            let key = command.arguments.firstIndex(of: "--resolve").map { command.arguments[$0 + 1] } ?? "current"
            return try await counter.perform(raw, key: key)
        })
        _ = try await probe.probeAll(hostname: "example.com", candidates: [Candidate(ip: "1.1.1.1"), Candidate(ip: "8.8.8.8")], settings: ProbeSettings(), networkID: UUID()) { _, _ in }
        let counts = await counter.snapshot()
        XCTAssertEqual(counts.started, 6); XCTAssertEqual(counts.maxSameKey, 1)
    }
    func testCancelledEmptyProbeAllDoesNotReportCompletedResult() async {
        let task = Task {
            withUnsafeCurrentTask { $0?.cancel() }
            return try await ConnectivityProbe().probeAll(hostname: "example.com", candidates: [], settings: ProbeSettings(), networkID: UUID()) { _, _ in }
        }
        do { _ = try await task.value; XCTFail("Expected cancellation") } catch is CancellationError {} catch { XCTFail("Unexpected error \(error)") }
    }
}

private actor CommandRecorder {
    var values: [String] = []
    func record(_ executable: String) { values.append(executable) }
}
private actor ProbeCounter {
    struct Snapshot { var started: Int; var finished: Int; var active: Int; var peak: Int; var maxSameKey: Int }
    private var started = 0, finished = 0, active = 0, peak = 0
    private var keys: [String: Int] = [:], maxSameKey = 0
    private let delay: UInt64
    init(delay: UInt64 = 10_000_000) { self.delay = delay }
    func perform(_ result: ProcessResult, key: String = "all") async throws -> ProcessResult {
        started += 1; active += 1; peak = max(peak, active)
        keys[key, default: 0] += 1; maxSameKey = max(maxSameKey, keys[key] ?? 0)
        defer { active -= 1; finished += 1; keys[key, default: 0] -= 1 }
        try await Task.sleep(nanoseconds: delay)
        return result
    }
    func snapshot() -> Snapshot { Snapshot(started: started, finished: finished, active: active, peak: peak, maxSameKey: maxSameKey) }
}
private final class ProgressRecorder: @unchecked Sendable {
    private let lock = NSLock()
    private var storage: [(Int, Int)] = []
    func record(_ done: Int, _ total: Int) { lock.lock(); storage.append((done, total)); lock.unlock() }
    var samples: [(Int, Int)] { lock.lock(); defer { lock.unlock() }; return storage }
}
