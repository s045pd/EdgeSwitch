import Foundation
import Darwin

public enum DNSResolver: String, Codable, CaseIterable, Sendable {
    case cloudflare, google
    public var label: String { self == .cloudflare ? "Cloudflare DoH（1.1.1.1）" : "Google DoH（8.8.8.8）" }
    internal var hostname: String { self == .cloudflare ? "cloudflare-dns.com" : "dns.google" }
    internal var address: String { self == .cloudflare ? "1.1.1.1" : "8.8.8.8" }
    internal var path: String { self == .cloudflare ? "/dns-query" : "/resolve" }
}
public struct DNSQueryService: Sendable {
    internal static let metricsMarker = "\nEDGESWITCH_DNS_METRICS\n"
    private let execute: @Sendable (ProcessCommand) async throws -> ProcessResult
    private let checkSystemCurl: Bool
    public init() {
        checkSystemCurl = true
        execute = { command in
            try await BoundedProcess().run(command, stdoutLimit: ProbeLimits.maxBodyBytes,
                stderrLimit: ProbeLimits.maxOutputBytes, deadline: ProbeLimits.requestTimeout + 0.5)
        }
    }
    internal init(execute: @escaping @Sendable (ProcessCommand) async throws -> ProcessResult) {
        self.execute = execute; checkSystemCurl = false
    }
    internal func queryFamily(hostname: String, type: String, resolver: DNSResolver, date: Date) async throws -> [Candidate] {
        let hostname = try DomainValidator.hostname(hostname)
        try Task.checkCancellation()
        if checkSystemCurl { try await CurlCapabilityGate.shared.check() }
        try Task.checkCancellation()
        return try await queryType(hostname: hostname, type: type, resolver: resolver, date: date)
    }

    /// System resolution is intentionally independent of the chosen public DoH resolver. It
    /// includes hosts/VPN/OS configuration and may return non-public observed addresses.
    public func systemAddresses(hostname: String) async throws -> [String] {
        let hostname = try DomainValidator.hostname(hostname)
        let operation = SystemResolverOperation(hostname: hostname)
        return try await withTaskCancellationHandler {
            try Task.checkCancellation()
            return try await withCheckedThrowingContinuation { operation.start($0) }
        } onCancel: { operation.cancel() }
    }
    public func query(hostname: String, resolver: DNSResolver) async throws -> [Candidate] {
        let hostname = try DomainValidator.hostname(hostname)
        let date = Date()
        try Task.checkCancellation()
        if checkSystemCurl { try await CurlCapabilityGate.shared.check() }
        try Task.checkCancellation()
        async let a = queryType(hostname: hostname, type: "A", resolver: resolver, date: date)
        async let aaaa = queryType(hostname: hostname, type: "AAAA", resolver: resolver, date: date)
        let records = try await a + aaaa
        try Task.checkCancellation()
        return try Self.merge(records)
    }
    private func queryType(hostname: String, type: String, resolver: DNSResolver, date: Date) async throws -> [Candidate] {
        let result = try await execute(Self.command(hostname: hostname, type: type, resolver: resolver))
        try Task.checkCancellation()
        guard result.exitCode == 0, !result.timedOut, !result.stdoutTruncated, !result.stderrTruncated else {
            throw EdgeSwitchError.unavailable("\(resolver.label) \(type) 查询失败\(result.timedOut || result.exitCode == 28 ? "：超时" : "（curl \(result.exitCode)）")；没有更改系统 DNS")
        }
        guard let stderr = String(data: result.stderr, encoding: .utf8),
              let marker = stderr.range(of: Self.metricsMarker, options: .backwards),
              let metadata = stderr[marker.upperBound...].data(using: .utf8),
              let metrics = try? JSONDecoder().decode(CurlMetrics.self, from: metadata),
              metrics.httpCode == 200, metrics.verifyResult == 0,
              metrics.redirectURL?.isEmpty ?? true,
              (metrics.timeAppConnect ?? 0) > 0,
              metrics.remoteIP.flatMap(canonicalObservedAddress) == resolver.address else {
            throw EdgeSwitchError.unavailable("公开 DNS 的 HTTPS、连接地址或响应状态核验失败；没有把它当作系统解析")
        }
        return try Self.decode(result.stdout, hostname: hostname, type: type, resolver: resolver, date: date)
    }
    internal static func command(hostname: String, type: String, resolver: DNSResolver) throws -> ProcessCommand {
        let hostname = try DomainValidator.hostname(hostname)
        guard type == "A" || type == "AAAA" else { throw ValidationError.invalid("只支持 A/AAAA 公开 DNS 查询") }
        var url = URLComponents()
        url.scheme = "https"; url.host = resolver.hostname; url.port = 443; url.path = resolver.path
        url.queryItems = [URLQueryItem(name: "name", value: hostname), URLQueryItem(name: "type", value: type)]
        guard let url = url.string else { throw ValidationError.invalid("公开 DNS 查询域名无效") }
        var arguments = ConnectivityProbe.safeArguments()
        // Resolver TLS identity stays a hostname. Pin its published public resolver address so
        // neither queried-domain hosts entries nor a resolver-host hosts entry can pollute DoH.
        arguments += ["--resolve", "\(resolver.hostname):443:\(resolver.address)",
            "--header", "Accept: application/dns-json", "--output", "-",
            "--write-out", "%{stderr}\(metricsMarker)%{json}\n", "--url", url]
        return ProcessCommand(executable: "/usr/bin/curl", arguments: arguments)
    }
    internal static func decode(_ body: Data, hostname: String, type: String, resolver: DNSResolver, date: Date) throws -> [Candidate] {
        let hostname = try DomainValidator.hostname(hostname)
        guard body.count <= ProbeLimits.maxBodyBytes, type == "A" || type == "AAAA" else {
            throw EdgeSwitchError.unavailable("DNS 响应超出上限或记录类型无效")
        }
        guard let response = try? JSONDecoder().decode(DNSJSONResponse.self, from: body) else {
            throw EdgeSwitchError.unavailable("公开 DNS JSON 响应无法解析")
        }
        guard response.Status == 0 else {
            throw EdgeSwitchError.unavailable(response.Status == 3 ? "公开 DNS 未找到该主机（NXDOMAIN）" : "公开 DNS 查询错误（状态 \(response.Status)）")
        }
        guard response.TC != true else { throw EdgeSwitchError.unavailable("公开 DNS 响应被截断，不能作为完整候选结果") }
        let wantedType = type == "A" ? 1 : 28
        if let questions = response.Question {
            guard questions.count == 1, questions[0].type == wantedType,
                  normalizedDNSName(questions[0].name) == hostname else {
                throw EdgeSwitchError.unavailable("公开 DNS 响应的问题与请求不符")
            }
        }
        let answers = response.Answer ?? []
        // An oversized complete response is fatal for the discovery round, even if another
        // source succeeded; otherwise >64 unique addresses could be hidden as a partial warning.
        guard answers.count <= 128 else { throw DNSCandidateCapacityError() }
        // Keep only addresses reachable from the queried name through a bounded CNAME chain.
        // The effective TTL is constrained by every preceding CNAME's TTL, not just A/AAAA.
        var reachable: [String: Int?] = [hostname: nil]
        for _ in 0..<32 {
            var changed = false
            for answer in answers where answer.type == 5 {
                guard let name = normalizedDNSName(answer.name), reachable.keys.contains(name),
                      let target = normalizedDNSName(answer.data) else { continue }
                let ttl = minimumTTL(reachable[name] ?? nil, validTTL(answer.TTL))
                if !reachable.keys.contains(target) {
                    reachable[target] = .some(ttl); changed = true
                } else {
                    let oldTTL = reachable[target] ?? nil
                    let newTTL = minimumTTL(oldTTL, ttl)
                    if oldTTL != newTTL { reachable[target] = .some(newTTL); changed = true }
                }
            }
            if !changed { break }
        }
        var records: [Candidate] = [], indices: [String: Int] = [:]
        for answer in answers where answer.type == wantedType {
            guard let name = normalizedDNSName(answer.name), reachable.keys.contains(name),
                  let canonical = canonicalObservedAddress(answer.data),
                  IPValidator.family(canonical) == (type == "A" ? 4 : 6) else { continue }
            // Reject private/non-public candidates without disguising them as routable public IPs.
            guard let ip = try? IPValidator.normalize(canonical) else { continue }
            let ttl = minimumTTL(reachable[name] ?? nil, validTTL(answer.TTL))
            if let index = indices[ip] {
                let existingTTL = records[index].dns?.ttl
                records[index].dns?.ttl = minimumTTL(existingTTL, ttl)
            } else {
                indices[ip] = records.count
                records.append(Candidate(ip: ip, source: .dns,
                    dns: DNSMetadata(resolver: resolver.label, queriedAt: date, recordType: type, ttl: ttl)))
            }
        }
        return try merge(records)
    }
    private static func normalizedDNSName(_ name: String) -> String? { try? DomainValidator.hostname(name) }
    internal static func merge(_ candidates: [Candidate]) throws -> [Candidate] {
        var seen = Set<String>()
        let unique = candidates.filter { seen.insert($0.ip).inserted }
        guard unique.count <= ProbeLimits.maxCandidates else {
            throw DNSCandidateCapacityError()
        }
        return unique
    }
    private static func validTTL(_ ttl: Int?) -> Int? { ttl.flatMap { $0 >= 0 ? $0 : nil } }
    private static func minimumTTL(_ left: Int?, _ right: Int?) -> Int? {
        if let left, let right { return min(left, right) }; return left ?? right
    }
}

private struct DNSJSONResponse: Decodable {
    let Status: Int; let TC: Bool?; let Question: [DNSJSONQuestion]?; let Answer: [DNSJSONAnswer]?
}
private struct DNSJSONQuestion: Decodable { let name: String; let type: Int }
private struct DNSJSONAnswer: Decodable { let name: String; let type: Int; let TTL: Int?; let data: String }

/// libc getaddrinfo cannot be forcibly cancelled. Bound the waiting caller, use one serial OS
/// resolver worker (never one detached thread per request), and skip cancelled queued requests.
/// One already-running libc call can finish after the 10s caller timeout; no system setting changes.
private final class SystemResolverOperation: @unchecked Sendable {
    private static let worker = DispatchQueue(label: "dev.edgeswitch.system-resolver", qos: .utility)
    private let lock = NSLock()
    private let hostname: String
    private var continuation: CheckedContinuation<[String], Error>?
    private var terminal: Result<[String], Error>?
    private var timer: DispatchSourceTimer?
    init(hostname: String) { self.hostname = hostname }
    func start(_ c: CheckedContinuation<[String], Error>) {
        lock.lock()
        if let terminal { lock.unlock(); c.resume(with: terminal); return }
        continuation = c
        let timer = DispatchSource.makeTimerSource(queue: .global(qos: .utility))
        timer.schedule(deadline: .now() + ProbeLimits.requestTimeout)
        timer.setEventHandler { [self] in complete(.failure(EdgeSwitchError.unavailable("系统解析超时；OS 内部查询可能稍后结束"))) }
        self.timer = timer; timer.resume()
        lock.unlock()
        Self.worker.async { [self] in
            lock.lock(); let skip = terminal != nil; lock.unlock()
            guard !skip else { return }
            complete(Self.resolve(hostname))
        }
    }
    func cancel() { complete(.failure(CancellationError())) }
    private func complete(_ result: Result<[String], Error>) {
        lock.lock()
        guard terminal == nil else { lock.unlock(); return }
        terminal = result; let c = continuation; continuation = nil
        timer?.cancel(); timer = nil; lock.unlock()
        c?.resume(with: result)
    }
    private static func resolve(_ hostname: String) -> Result<[String], Error> {
        var hints = addrinfo(); hints.ai_family = AF_UNSPEC; hints.ai_socktype = SOCK_STREAM; hints.ai_protocol = IPPROTO_TCP
        var head: UnsafeMutablePointer<addrinfo>?
        let error = getaddrinfo(hostname, nil, &hints, &head)
        guard error == 0 else { return .failure(EdgeSwitchError.unavailable("系统 DNS 解析失败：\(String(cString: gai_strerror(error)))")) }
        defer { if let head { freeaddrinfo(head) } }
        var result: [String] = [], seen = Set<String>(), current = head
        while let entry = current {
            let info = entry.pointee
            var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            if let address = info.ai_addr, getnameinfo(address, info.ai_addrlen, &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0,
               let ip = canonicalObservedAddress(String(cString: host)), seen.insert(ip).inserted {
                result.append(ip)
            }
            current = info.ai_next
            if result.count >= ProbeLimits.maxCandidates { break }
        }
        return .success(result)
    }
}

/// Capacity is fatal even when a different family/resolver returned usable records.
internal struct DNSCandidateCapacityError: Error, LocalizedError, Sendable {
    var errorDescription: String? { "公开 DNS 返回的候选超过 \(ProbeLimits.maxCandidates) 个或完整回答超过 128 条；没有静默裁剪或开始批量检测" }
}
