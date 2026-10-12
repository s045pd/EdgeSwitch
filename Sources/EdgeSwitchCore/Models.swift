import Foundation

public enum ProbeScheme: String, Codable, CaseIterable, Sendable { case https, http }
public enum ProbeMode: String, Codable, CaseIterable, Sendable { case http, websocket
    public var label: String { self == .websocket ? "WebSocket 握手" : "网页 / HTTP" }
}
public enum ProbeLimits {
    public static let concurrency = 4, trials = 3, maxCandidates = 64, maxDomains = 128
    public static let connectTimeout = 3.0, requestTimeout = 10.0
    public static let maxBodyBytes = 65_536, maxOutputBytes = 32_768
}
public struct ProbeSettings: Codable, Equatable, Sendable {
    public var mode: ProbeMode = .http
    public var scheme: ProbeScheme = .https
    public var port: Int = 443
    public var path: String = "/"
    public var expectedStatusCodes: [Int] = [200, 204]
    public init() {}
    enum CodingKeys: String, CodingKey { case mode, scheme, port, path, expectedStatusCodes }
    public init(from decoder:Decoder) throws {
        let c = try decoder.container(keyedBy:CodingKeys.self)
        mode = try c.decodeIfPresent(ProbeMode.self,forKey:.mode) ?? .http
        scheme = try c.decode(ProbeScheme.self,forKey:.scheme)
        port = try c.decode(Int.self,forKey:.port)
        path = try c.decode(String.self,forKey:.path)
        expectedStatusCodes = try c.decode([Int].self,forKey:.expectedStatusCodes)
    }
    public func validated() throws -> Self {
        guard (1...65535).contains(port), path.hasPrefix("/"), path.utf8.count <= 2048,
              !path.contains("#"), !path.contains("\\"), !path.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) || CharacterSet.whitespaces.contains($0) }),
              let decoded = path.removingPercentEncoding,
              !decoded.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) }),
              !expectedStatusCodes.isEmpty, expectedStatusCodes.count <= 20,
              expectedStatusCodes.allSatisfy({ (100...599).contains($0) }) else { throw ValidationError.invalid("检测端口、路径或健康状态码无效") }
        return self
    }
    public func url(hostname: String) throws -> String {
        let h = try DomainValidator.hostname(hostname); _ = try validated()
        return "\(scheme.rawValue)://\(h):\(port)\(path)"
    }
}
public enum CandidateSource: String, Codable, Sendable { case manual, dns, imported, cdn
    public var label: String { switch self { case .manual: return "手工"; case .dns: return "公开 DNS"; case .imported: return "导入"; case .cdn: return "Cloudflare 官方入口池" } }
}
public struct DNSMetadata: Codable, Equatable, Sendable {
    public var resolver: String; public var queriedAt: Date; public var recordType: String; public var ttl: Int?
    public init(resolver: String, queriedAt: Date, recordType: String, ttl: Int?) { self.resolver = resolver; self.queriedAt = queriedAt; self.recordType = recordType; self.ttl = ttl }
}
public struct CDNMetadata: Codable, Equatable, Sendable {
    public var sourceURL: String; public var cidr: String; public var queriedAt: Date
    public init(sourceURL: String, cidr: String, queriedAt: Date) { self.sourceURL = sourceURL; self.cidr = cidr; self.queriedAt = queriedAt }
}
public enum LayerState: String, Codable, Sendable { case passed, failed, unavailable, notApplicable }
public enum ServiceHealth: String, Codable, Sendable { case healthy, redirect, denied, rateLimited, originError, unexpectedStatus, unreachable, cancelled }
public struct ProbeAttempt: Codable, Equatable, Sendable {
    public var date: Date = Date(); public var connectedIP: String?
    public var tcp: LayerState = .unavailable, tls: LayerState = .unavailable, http: LayerState = .unavailable
    public var webSocket: LayerState?
    public var statusCode: Int?; public var tcpMilliseconds: Double?; public var tlsMilliseconds: Double?; public var firstByteMilliseconds: Double?
    public var health: ServiceHealth = .unreachable; public var error: String?; public var redirectHost: String?; public var bodyTruncated = false
    public init() {}
}
public struct ProbeSummary: Codable, Equatable, Sendable {
    public var attempts: [ProbeAttempt]; public var stale: Bool = false; public var networkID: UUID
    public init(attempts: [ProbeAttempt], networkID: UUID, stale: Bool = false) { self.attempts = attempts; self.networkID = networkID; self.stale = stale }
    public var healthyCount: Int { attempts.filter { $0.health == .healthy }.count }
    public var successRate: Double { attempts.isEmpty ? 0 : Double(healthyCount) / Double(attempts.count) }
    public var latest: ProbeAttempt? { attempts.last }
    public var medianFirstByte: Double? { median(attempts.filter { $0.health == .healthy }.compactMap(\.firstByteMilliseconds)) }
    public var medianTCP: Double? { median(attempts.filter { $0.health == .healthy }.compactMap(\.tcpMilliseconds)) }
    private func median(_ values: [Double]) -> Double? { let s = values.sorted(); guard !s.isEmpty else { return nil }; return s[s.count / 2] }
}
public struct Candidate: Identifiable, Codable, Equatable, Sendable {
    public var id: UUID = UUID(); public var ip: String; public var source: CandidateSource; public var addedAt: Date = Date()
    public var dns: DNSMetadata?; public var dnsSources: [DNSMetadata]?; public var cdn: CDNMetadata?; public var result: ProbeSummary?
    public init(ip: String, source: CandidateSource = .manual, dns: DNSMetadata? = nil, dnsSources: [DNSMetadata]? = nil, cdn: CDNMetadata? = nil) { self.ip = ip; self.source = source; self.dns = dns; self.dnsSources = dnsSources; self.cdn = cdn }
}
public struct DomainRecord: Identifiable, Codable, Equatable, Sendable {
    public var id: UUID = UUID(); public var hostname: String; public var note: String = ""; public var settings = ProbeSettings(); public var candidates: [Candidate] = []
    public var desiredIPv4: String?; public var desiredIPv6: String?
    public init(hostname: String) { self.hostname = hostname }
}
public struct HostMapping: Codable, Equatable, Sendable {
    public var hostname: String; public var ipv4: String?; public var ipv6: String?
    public init(hostname: String, ipv4: String? = nil, ipv6: String? = nil) { self.hostname = hostname; self.ipv4 = ipv4; self.ipv6 = ipv6 }
    public func validated() throws -> Self {
        let h = try DomainValidator.hostname(hostname)
        let v4 = try ipv4.map(IPValidator.normalize), v6 = try ipv6.map(IPValidator.normalize)
        guard (v4 != nil || v6 != nil), v4.map({ IPValidator.family($0) == 4 }) ?? true, v6.map({ IPValidator.family($0) == 6 }) ?? true else { throw ValidationError.invalid("每个主机只能包含一个 IPv4 和/或一个 IPv6") }
        return HostMapping(hostname: h, ipv4: v4, ipv6: v6)
    }
    public var addresses: [String] { [ipv4, ipv6].compactMap { $0 } }
}
public struct ManagedState: Codable, Equatable, Sendable {
    public var digest: String; public var mappings: [HostMapping]; public var managedDigest: String; public var removalLease:RemovalLease?
    public init(digest: String, mappings: [HostMapping], managedDigest: String) { self.digest = digest; self.mappings = mappings; self.managedDigest = managedDigest }
}
public struct ChangeRequest: Codable, Equatable, Sendable {
    public var version: Int = 1; public var id: UUID; public var expectedDigest: String; public var mappings: [HostMapping]
    public init(id: UUID = UUID(), expectedDigest: String, mappings: [HostMapping]) { self.id = id; self.expectedDigest = expectedDigest; self.mappings = mappings }
}
public struct ChangePreview: Codable, Equatable, Sendable {
    public var request: ChangeRequest; public var before: ManagedState; public var after: [HostMapping]; public var diff: String
    public init(request: ChangeRequest, before: ManagedState, after: [HostMapping], diff: String) { self.request = request; self.before = before; self.after = after; self.diff = diff }
}
public struct ChangeReceipt: Codable, Equatable, Sendable {
    public var id: UUID; public var state: ManagedState; public var written: Bool; public var readbackVerified: Bool; public var warning: String?
    public init(id: UUID, state: ManagedState, written: Bool, readbackVerified: Bool, warning: String? = nil) { self.id = id; self.state = state; self.written = written; self.readbackVerified = readbackVerified; self.warning = warning }
}
public struct CacheRefreshResult: Codable, Equatable, Sendable {
    public var succeeded: Bool; public var detail: String
    public init(succeeded: Bool, detail: String) { self.succeeded = succeeded; self.detail = detail }
}
public enum EdgeSwitchError: Error, LocalizedError, Equatable {
    case invalid(String), conflict(String), versionConflict, permission(String), unavailable(String), io(String), uncertain(String)
    public var errorDescription: String? { switch self { case .invalid(let s), .conflict(let s), .permission(let s), .unavailable(let s), .io(let s), .uncertain(let s): return s; case .versionConflict: return "hosts 已被外部修改，请重新读取并预览；没有覆盖外部更改" } }
}
public struct RemovalLease: Codable,Equatable,Sendable {
    public var id:UUID; public var ownerUID:UInt32
    public init(id:UUID,ownerUID:UInt32) { self.id = id; self.ownerUID = ownerUID }
}
