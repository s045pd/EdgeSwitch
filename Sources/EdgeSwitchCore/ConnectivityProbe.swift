import Foundation
public struct ConnectivityProbe: Sendable {
    private let execute: @Sendable (ProcessCommand) async throws -> ProcessResult
    private let checkSystemCurl: Bool
    public init() {
        checkSystemCurl = true
        execute = { command in
            try await BoundedProcess().run(command, stdoutLimit: ProbeLimits.maxOutputBytes - 4096,
                stderrLimit: 4096, deadline: ProbeLimits.requestTimeout + 0.5)
        }
    }
    internal init(execute: @escaping @Sendable (ProcessCommand) async throws -> ProcessResult) {
        self.execute = execute; checkSystemCurl = false
    }

    public func probe(hostname: String, ip: String?, settings: ProbeSettings) async throws -> ProbeAttempt {
        if settings.mode == .websocket {
            return try await WebSocketProbe(execute: execute, checkSystemCurl: checkSystemCurl)
                .probe(hostname: hostname, ip: ip, settings: settings)
        }
        let command = try Self.command(hostname: hostname, ip: ip, settings: settings)
        try Task.checkCancellation()
        if checkSystemCurl { try await CurlCapabilityGate.shared.check() }
        try Task.checkCancellation()
        let result = try await execute(command)
        try Task.checkCancellation()
        return Self.interpret(result, expectedIP: try ip.map(IPValidator.normalize), settings: settings)
    }
    public func probeAll(hostname: String, candidates: [Candidate], settings: ProbeSettings, networkID: UUID,
                         progress: @Sendable (Int, Int) -> Void) async throws -> [String: ProbeSummary] {
        let hostname = try DomainValidator.hostname(hostname); _ = try settings.validated()
        guard candidates.count <= ProbeLimits.maxCandidates else { throw ValidationError.invalid("候选 IP 超过单次检测上限") }
        var seen = Set<String>()
        let ips = try candidates.map { try IPValidator.normalize($0.ip) }.filter { seen.insert($0).inserted }
        let total = ips.count * ProbeLimits.trials
        try Task.checkCancellation()
        progress(0, total)
        guard !ips.isEmpty else { return [:] }
        try Task.checkCancellation()
        return try await withThrowingTaskGroup(of: (String, ProbeAttempt).self) { group in
            // Each attempt is a bounded child. A slot is reused only after its runner has reaped.
            var next = 0, completed = 0
            var attempts: [String: [ProbeAttempt]] = [:]
            for _ in 0..<min(ProbeLimits.concurrency, ips.count) {
                let ip = ips[next]; next += 1
                group.addTask { (ip, try await probe(hostname: hostname, ip: ip, settings: settings)) }
            }
            do {
                while let (ip, attempt) = try await group.next() {
                    try Task.checkCancellation()
                    attempts[ip, default: []].append(attempt)
                    completed += 1; progress(completed, total)
                    // Three independent, sequential small requests per candidate; never burst
                    // all its trials in parallel. Other candidates can use the remaining slots.
                    if (attempts[ip]?.count ?? 0) < ProbeLimits.trials {
                        group.addTask { (ip, try await probe(hostname: hostname, ip: ip, settings: settings)) }
                    } else if next < ips.count {
                        let ip = ips[next]; next += 1
                        group.addTask { (ip, try await probe(hostname: hostname, ip: ip, settings: settings)) }
                    }
                }
            } catch { group.cancelAll(); throw error }
            return attempts.mapValues { ProbeSummary(attempts: $0.sorted { $0.date < $1.date }, networkID: networkID) }
        }
    }
    internal static func safeArguments(scheme: ProbeScheme = .https) -> [String] {
        ["-q", "--silent", "--show-error", "--globoff", "--disallow-username-in-url", "--http1.1",
         "--proxy", "", "--noproxy", "*", "--proto", "=\(scheme.rawValue)",
         "--proto-redir", "=\(scheme.rawValue)", "--max-redirs", "0", "--retry", "0",
         "--request", "GET", "--connect-timeout", seconds(ProbeLimits.connectTimeout), "--max-time", seconds(ProbeLimits.requestTimeout),
         "--max-filesize", String(ProbeLimits.maxBodyBytes)]
    }
    internal static func command(hostname: String, ip: String?, settings: ProbeSettings) throws -> ProcessCommand {
        let hostname = try DomainValidator.hostname(hostname)
        let settings = try settings.validated()
        var arguments = safeArguments(scheme: settings.scheme)
        if let ip {
            let ip = try IPValidator.normalize(ip)
            let address = IPValidator.family(ip) == 6 ? "[\(ip)]" : ip
            arguments += ["--resolve", "\(hostname):\(settings.port):\(address)"]
        }
        arguments += ["--output", "/dev/null", "--write-out", "%{json}", "--url", try settings.url(hostname: hostname)]
        return ProcessCommand(executable: "/usr/bin/curl", arguments: arguments)
    }
    internal static func interpret(_ result: ProcessResult, expectedIP: String?, settings: ProbeSettings) -> ProbeAttempt {
        var attempt = ProbeAttempt()
        if settings.scheme == .http { attempt.tls = .notApplicable }
        guard !result.stdoutTruncated, !result.stderrTruncated,
              let metrics = try? JSONDecoder().decode(CurlMetrics.self, from: result.stdout) else {
            attempt.error = result.timedOut ? "检测进程超时；指标不可用" : "检测输出超出上限或指标无法解析；没有把它判为健康"
            return attempt
        }
        attempt.connectedIP = metrics.remoteIP.flatMap(canonicalObservedAddress)
        let lookup = metrics.timeNameLookup.flatMap(nonnegative)
        let connect = metrics.timeConnect.flatMap(positive)
        let tls = metrics.timeAppConnect.flatMap(positive)
        let firstByte = metrics.timeStartTransfer.flatMap(positive)
        let tlsErrors: Set<Int32> = [35, 51, 53, 54, 58, 59, 60, 64, 66, 77, 80, 82, 83, 90, 91]
        if let connect {
            attempt.tcp = .passed
            if let lookup { attempt.tcpMilliseconds = milliseconds(connect - lookup) }
        } else if result.exitCode == 7 || result.exitCode == 28 || result.timedOut { attempt.tcp = .failed }
        if settings.scheme == .https {
            if tlsErrors.contains(result.exitCode) || (metrics.verifyResult ?? 0) != 0 { attempt.tls = .failed }
            else if let tls, let connect, metrics.verifyResult == 0 {
                attempt.tls = .passed; attempt.tlsMilliseconds = milliseconds(tls - connect)
            }
        }
        if let firstByte, let lookup { attempt.firstByteMilliseconds = milliseconds(firstByte - lookup) }
        if let status = metrics.httpCode, (100...599).contains(status) {
            attempt.statusCode = status; attempt.http = .passed
        }
        attempt.bodyTruncated = result.exitCode == 63
        if let redirect = metrics.redirectURL, !redirect.isEmpty {
            attempt.redirectHost = URLComponents(string: redirect)?.host?.lowercased()
        }
        // Layer outcomes remain visible even if an unexpected route or transport error prevents
        // this attempt from being eligible for recommendation.
        if let expectedIP, attempt.connectedIP != canonicalObservedAddress(expectedIP),
           attempt.connectedIP != nil || attempt.tcp == .passed || attempt.http == .passed {
            attempt.error = "实际连接地址与指定候选不符或无法核验；没有把结果归给该候选 IP"
            return attempt
        }
        if settings.scheme == .https && attempt.tls != .passed {
            if result.timedOut || result.exitCode == 28 { attempt.error = "TLS 阶段超时；证书验证未完成" }
            else { attempt.error = attempt.tls == .failed ? "TLS/证书或域名验证失败（curl \(result.exitCode)）" : transportError(result) }
            return attempt
        }
        guard let status = attempt.statusCode else { attempt.error = transportError(result); return attempt }
        switch status {
        case 300...399: attempt.health = .redirect
        case 403: attempt.health = .denied
        case 429: attempt.health = .rateLimited
        case 521, 522, 523, 524, 525, 526: attempt.health = .originError
        default:
            if !result.timedOut && (result.exitCode == 0 || result.exitCode == 63), attempt.tcp == .passed {
                attempt.health = settings.expectedStatusCodes.contains(status) ? .healthy : .unexpectedStatus
            } else { attempt.error = transportError(result) }
        }
        if result.timedOut || (result.exitCode != 0 && result.exitCode != 63) { attempt.error = transportError(result) }
        return attempt
    }
    private static func nonnegative(_ value: Double) -> Double? { value.isFinite && value >= 0 ? value : nil }
    private static func seconds(_ value: Double) -> String { value.rounded() == value ? String(Int(value)) : String(value) }
    private static func positive(_ value: Double) -> Double? { value.isFinite && value > 0 ? value : nil }
    private static func milliseconds(_ value: Double) -> Double? { nonnegative(value).map { $0 * 1000 } }
    private static func transportError(_ result: ProcessResult) -> String {
        if result.timedOut || result.exitCode == 28 { return "检测超时（TCP/TLS/HTTP 各层按已获得的证据展示）" }
        switch result.exitCode {
        case 6: return "系统 DNS 解析失败"
        case 7: return "TCP 连接失败"
        case 63: return "响应体达到上限，但未取得足够的 HTTP/TLS 验证信息"
        case 0: return "没有取得完整的连接或 HTTP 指标"
        default: return "检测未完成（curl \(result.exitCode)）；不把未知错误判为线路健康"
        }
    }
}

internal struct CurlMetrics: Decodable, Sendable {
    var remoteIP: String?; var httpCode: Int?; var timeNameLookup: Double?; var timeConnect: Double?
    var timeAppConnect: Double?; var timeStartTransfer: Double?; var verifyResult: Int?; var redirectURL: String?
    enum CodingKeys: String, CodingKey {
        case remoteIP = "remote_ip", httpCode = "http_code", timeNameLookup = "time_namelookup"
        case timeConnect = "time_connect", timeAppConnect = "time_appconnect", timeStartTransfer = "time_starttransfer"
        case verifyResult = "ssl_verify_result", redirectURL = "redirect_url"
    }
}

internal enum CurlCapabilities {
    static func validateOutput(_ output: Data) throws {
        guard output.count <= 8192, let text = String(data: output, encoding: .utf8) else {
            throw EdgeSwitchError.unavailable("无法读取系统 curl 的受限能力信息")
        }
        let lines = text.split(separator: "\n")
        let first = lines.first?.split(whereSeparator: { $0.isWhitespace }) ?? []
        guard first.count >= 2, first[0] == "curl" else { throw EdgeSwitchError.unavailable("系统 curl 版本信息无效") }
        let version = first[1].split(separator: ".")
        guard version.count >= 3, let major = Int(version[0]), let minor = Int(version[1]),
              Int(version[2].prefix(while: { $0.isNumber })) != nil, (major, minor) >= (8, 4) else {
            throw EdgeSwitchError.unavailable("系统 curl 至少需要 8.4，以便对未知长度响应执行传输中体积上限；未启动网络检测")
        }
        let protocols = lines.first { $0.hasPrefix("Protocols:") }?.split(whereSeparator: { $0.isWhitespace }) ?? []
        let features = lines.first { $0.hasPrefix("Features:") }?.split(whereSeparator: { $0.isWhitespace }) ?? []
        guard protocols.contains("https"), protocols.contains("http"), features.contains("SSL") else {
            throw EdgeSwitchError.unavailable("系统 curl 缺少 HTTP/HTTPS 或 TLS 支持；未启动网络检测")
        }
    }
}

internal actor CurlCapabilityGate {
    static let shared = CurlCapabilityGate()
    private var checked = false
    func check() async throws {
        guard !checked else { return }
        // Each initial caller owns its short capability process, so cancellation always reaps
        // that child. Actor reentrancy may duplicate the first check, but successful checks are
        // cached and no unstructured background child escapes cancellation ownership.
        let result = try await BoundedProcess().run(ProcessCommand(executable: "/usr/bin/curl", arguments: ["-q", "--version"]),
            stdoutLimit: 8192, stderrLimit: 1024, deadline: 2)
        guard result.exitCode == 0, !result.timedOut, !result.stdoutTruncated, !result.stderrTruncated else {
            throw EdgeSwitchError.unavailable("系统 curl 能力检查失败；未启动网络检测")
        }
        try CurlCapabilities.validateOutput(result.stdout)
        checked = true
    }
}
