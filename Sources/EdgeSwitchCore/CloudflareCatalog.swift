import Foundation
import Darwin

/// A validated, fresh official proxy-range directory, never an offline fallback address list.
internal struct CloudflareDirectory: Sendable {
    static let endpoint = "https://api.cloudflare.com/client/v4/ips"
    static let maximumAge: TimeInterval = 24 * 60 * 60
    var sourceURL: String { Self.endpoint }
    let queriedAt: Date
    private let ranges: [CatalogCIDR]

    static func decode(_ body: Data, queriedAt: Date) throws -> Self {
        guard body.count <= ProbeLimits.maxBodyBytes,
              let response = try? JSONDecoder().decode(CatalogResponse.self, from: body), response.success,
              (1...64).contains(response.result.ipv4_cidrs.count), (1...64).contains(response.result.ipv6_cidrs.count) else {
            throw EdgeSwitchError.unavailable("Cloudflare 官方目录成功状态、数组类型、大小或条目数无效")
        }
        let v4 = try response.result.ipv4_cidrs.map { try CatalogCIDR($0, family: 4) }
        let v6 = try response.result.ipv6_cidrs.map { try CatalogCIDR($0, family: 6) }
        let ranges = v4 + v6
        guard Set(ranges.map(\.canonical)).count == ranges.count else {
            throw EdgeSwitchError.unavailable("Cloudflare 官方目录包含重复 CIDR")
        }
        return Self(queriedAt: queriedAt, ranges: ranges)
    }
    func isFresh(at date: Date) -> Bool {
        let age = date.timeIntervalSince(queriedAt)
        return age.isFinite && age >= 0 && age < Self.maximumAge
    }
    func contains(_ ip: String) -> Bool {
        guard let normalized = try? IPValidator.normalize(ip) else { return false }
        return ranges.contains { $0.contains(normalized) }
    }
    /// O(directory count * fixed quota), independent of the size of any CIDR. No enumeration,
    /// scan, or network request occurs here. A seed changes a small local sample only.
    func sample(excluding: Set<String>, capacity: Int, seed: UInt64 = UInt64.random(in: .min ... .max)) -> [Candidate] {
        guard capacity > 0 else { return [] }
        var seen = Set(excluding.compactMap { try? IPValidator.normalize($0) }), candidates: [Candidate] = []
        for (family, quota) in [(4, 6), (6, 2)] {
            let matching = ranges.filter { $0.family == family }
            var count = 0
            // Even a tiny /30 or many excluded addresses cannot turn this into an unbounded loop.
            for attempt in 0..<(matching.count * quota * 4) {
                guard count < quota, candidates.count < min(capacity, ProbeLimits.maxCandidates) else { break }
                let range = matching[attempt % matching.count]
                let mixed = Self.mixed(seed &+ UInt64(attempt) &+ UInt64(family) &* 1_000_003)
                guard let ip = range.member(seed: mixed), !excluding.contains(ip), seen.insert(ip).inserted else { continue }
                candidates.append(Candidate(ip: ip, source: .cdn,
                    cdn: CDNMetadata(sourceURL: sourceURL, cidr: range.canonical, queriedAt: queriedAt)))
                count += 1
            }
        }
        return candidates
    }
    private static func mixed(_ input: UInt64) -> UInt64 {
        var x = input &+ 0x9e3779b97f4a7c15
        x = (x ^ (x >> 30)) &* 0xbf58476d1ce4e5b9
        x = (x ^ (x >> 27)) &* 0x94d049bb133111eb
        return x ^ (x >> 31)
    }
}
private struct CatalogResponse: Decodable {
    let success: Bool; let result: CatalogRanges
}
private struct CatalogRanges: Decodable { let ipv4_cidrs: [String]; let ipv6_cidrs: [String] }

/// The directory must describe entire public networks, not just have a public first IP.
/// In particular, endpoint validation alone would accept a broad range crossing 198.18/15.
private struct CatalogCIDR: Sendable {
    let canonical: String, family: Int, prefix: Int, network: [UInt8]
    init(_ input: String, family: Int) throws {
        let parts = input.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2, let prefix = Int(parts[1]), String(prefix) == parts[1],
              (family == 4 ? 8...30 : 19...64).contains(prefix),
              let address = try? IPValidator.normalize(String(parts[0])), IPValidator.family(address) == family,
              "\(address)/\(prefix)" == input, let bytes = Self.bytes(address, family: family),
              Self.mask(bytes, prefix: prefix) == bytes else {
            throw EdgeSwitchError.unavailable("Cloudflare 官方目录 CIDR 不是规范、同族、公网网段或前缀不受支持：\(input)")
        }
        let last = Self.last(bytes, prefix: prefix)
        guard Self.text(last, family: family).flatMap({ try? IPValidator.normalize($0) }) != nil,
              !Self.reserved(family).contains(where: { interval in
                  let lower = Self.mask(interval.bytes, prefix: interval.prefix)
                  let upper = Self.last(lower, prefix: interval.prefix)
                  return !last.lexicographicallyPrecedes(lower) && !upper.lexicographicallyPrecedes(bytes)
              }) else {
            throw EdgeSwitchError.unavailable("Cloudflare 官方目录网段覆盖了私有或保留地址：\(input)")
        }
        self.canonical = input; self.family = family; self.prefix = prefix; self.network = bytes
    }
    func contains(_ ip: String) -> Bool {
        guard IPValidator.family(ip) == family, let bytes = Self.bytes(ip, family: family) else { return false }
        return Self.mask(bytes, prefix: prefix) == network
    }
    func member(seed: UInt64) -> String? {
        var bytes = network
        if family == 4 {
            let hostMask = (UInt64(1) << (32 - prefix)) - 1
            // Strictly exclude IPv4 network and broadcast, including tiny /30 networks.
            let value = network.reduce(UInt64(0)) { ($0 << 8) | UInt64($1) } + 1 + seed % (hostMask - 1)
            bytes = (0..<4).map { UInt8((value >> ((3 - $0) * 8)) & 255) }
        } else {
            // Validated IPv6 prefixes are <= /64, so a bounded nonzero low-64-bit offset
            // is contained without allocating a 128-bit range or enumerating its members.
            let offset = seed == 0 ? 1 : seed
            for index in 8..<16 { bytes[index] = UInt8((offset >> ((15 - index) * 8)) & 255) }
        }
        guard let text = Self.text(bytes, family: family), let ip = try? IPValidator.normalize(text), contains(ip) else { return nil }
        return ip
    }
    private static func bytes(_ ip: String, family: Int) -> [UInt8]? {
        if family == 4 {
            var address = in_addr(); guard inet_pton(AF_INET, ip, &address) == 1 else { return nil }
            return withUnsafeBytes(of: address) { Array($0) }
        }
        var address = in6_addr(); guard inet_pton(AF_INET6, ip, &address) == 1 else { return nil }
        return withUnsafeBytes(of: address) { Array($0) }
    }
    private static func text(_ bytes: [UInt8], family: Int) -> String? {
        var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        let result = bytes.withUnsafeBytes { inet_ntop(family == 4 ? AF_INET : AF_INET6, $0.baseAddress, &buffer, socklen_t(buffer.count)) }
        return result == nil ? nil : String(cString: buffer).lowercased()
    }
    private static func mask(_ bytes: [UInt8], prefix: Int) -> [UInt8] {
        bytes.enumerated().map { index, byte in
            let bits = min(8, max(0, prefix - index * 8))
            let mask = bits == 0 ? UInt8(0) : UInt8(truncatingIfNeeded: UInt16(255) << (8 - bits))
            return byte & mask
        }
    }
    private static func last(_ bytes: [UInt8], prefix: Int) -> [UInt8] {
        let inverse = mask([UInt8](repeating: 255, count: bytes.count), prefix: prefix).map { ~$0 }
        return zip(bytes, inverse).map { $0 | $1 }
    }
    private static func reserved(_ family: Int) -> [(bytes: [UInt8], prefix: Int)] {
        let ranges = family == 4
            ? ["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
               "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15",
               "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/3"]
            : ["2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20"]
        return ranges.compactMap { raw in
            let parts = raw.split(separator: "/")
            guard let bytes = bytes(String(parts[0]), family: family), let prefix = Int(parts[1]) else { return nil }
            return (bytes, prefix)
        }
    }
}

/// One process-memory cache, never persisted and never containing the queried user hostname.
internal actor CloudflareCatalogCache {
    static let shared = CloudflareCatalogCache()
    private var value: CloudflareDirectory?
    func fresh(at date: Date) -> CloudflareDirectory? {
        guard let value, value.isFresh(at: date) else { self.value = nil; return nil }
        return value
    }
    func store(_ directory: CloudflareDirectory) { value = directory }
}
internal struct CloudflareCatalogService: Sendable {
    static let metricsMarker = "\nEDGESWITCH_CATALOG_METRICS\n"
    private let bootstrap: @Sendable (DiscoveryDNSSelection) async throws -> [String]
    private let execute: @Sendable (ProcessCommand) async throws -> ProcessResult
    private let cache: CloudflareCatalogCache
    private let now: @Sendable () -> Date
    private let checkSystemCurl: Bool
    init() {
        self.init(dns: DNSQueryService(), execute: { command in
            try await BoundedProcess().run(command, stdoutLimit: ProbeLimits.maxBodyBytes,
                stderrLimit: ProbeLimits.maxOutputBytes, deadline: ProbeLimits.requestTimeout + 0.5)
        }, cache: .shared, now: { Date() }, checkSystemCurl: true)
    }
    internal init(bootstrap: @escaping @Sendable (DiscoveryDNSSelection) async throws -> [String],
        execute: @escaping @Sendable (ProcessCommand) async throws -> ProcessResult,
        cache: CloudflareCatalogCache, now: @escaping @Sendable () -> Date) {
        self.bootstrap = bootstrap; self.execute = execute; self.cache = cache; self.now = now; checkSystemCurl = false
    }
    internal init(dns: DNSQueryService, execute: @escaping @Sendable (ProcessCommand) async throws -> ProcessResult,
        cache: CloudflareCatalogCache, now: @escaping @Sendable () -> Date, checkSystemCurl: Bool = false) {
        bootstrap = { selection in
            try await CandidateDiscoveryService.collectDNS(hostname: "api.cloudflare.com", selection: selection, date: now()) {
                try await dns.queryFamily(hostname: $0, type: $1, resolver: $2, date: $3)
            }.candidates.map(\.ip)
        }
        self.execute = execute; self.cache = cache; self.now = now; self.checkSystemCurl = checkSystemCurl
    }
    static func command(ip: String) throws -> ProcessCommand {
        let ip = try IPValidator.normalize(ip)
        let address = IPValidator.family(ip) == 6 ? "[\(ip)]" : ip
        var arguments = ConnectivityProbe.safeArguments()
        arguments += ["--resolve", "api.cloudflare.com:443:\(address)", "--header", "Accept: application/json",
            "--output", "-", "--write-out", "%{stderr}\(metricsMarker)%{json}\n", "--url", CloudflareDirectory.endpoint]
        return ProcessCommand(executable: "/usr/bin/curl", arguments: arguments)
    }
    func directory(selection: DiscoveryDNSSelection) async throws -> CloudflareDirectory {
        try Task.checkCancellation()
        if let cached = await cache.fresh(at: now()) { try Task.checkCancellation(); return cached }
        if checkSystemCurl { try await CurlCapabilityGate.shared.check() }
        try Task.checkCancellation()
        let answers = try await bootstrap(selection)
        try Task.checkCancellation()
        var seen = Set<String>()
        // IPv4 first so unreachable local IPv6 cannot exhaust both bounded attempts. There
        // are no baked API addresses: all attempted IPs are this selected DoH bootstrap's.
        let ips = answers.compactMap { try? IPValidator.normalize($0) }.filter { seen.insert($0).inserted }
            .sorted { IPValidator.family($0) < IPValidator.family($1) }
        guard !ips.isEmpty else { throw EdgeSwitchError.unavailable("所选公开 DoH 无法获取官方 API 的公网连接地址") }
        var failures: [String] = []
        for ip in ips.prefix(2) {
            do {
                try Task.checkCancellation()
                let result = try await execute(Self.command(ip: ip))
                try Task.checkCancellation()
                try Self.verify(result, expectedIP: ip)
                let directory = try CloudflareDirectory.decode(result.stdout, queriedAt: now())
                await cache.store(directory)
                try Task.checkCancellation()
                return directory
            } catch is CancellationError { throw CancellationError() }
            catch { try Task.checkCancellation(); failures.append(error.localizedDescription) }
        }
        throw EdgeSwitchError.unavailable("官方目录的至多两次固定 IP HTTPS 获取失败：\(failures.joined(separator: "；"))")
    }
    private static func verify(_ result: ProcessResult, expectedIP: String) throws {
        guard result.exitCode == 0, !result.timedOut, !result.stdoutTruncated, !result.stderrTruncated,
              result.stdout.count <= ProbeLimits.maxBodyBytes, result.stderr.count <= ProbeLimits.maxOutputBytes,
              let stderr = String(data: result.stderr, encoding: .utf8),
              let marker = stderr.range(of: metricsMarker, options: .backwards),
              let data = stderr[marker.upperBound...].data(using: .utf8),
              let metrics = try? JSONDecoder().decode(CurlMetrics.self, from: data),
              metrics.httpCode == 200, metrics.verifyResult == 0, metrics.redirectURL?.isEmpty ?? true,
              let tls = metrics.timeAppConnect, tls.isFinite, tls > 0,
              metrics.remoteIP.flatMap(canonicalObservedAddress) == expectedIP else {
            throw EdgeSwitchError.unavailable("官方目录 HTTPS 状态、证书、固定远端地址或输出边界核验失败（不接受重定向）")
        }
    }
}
