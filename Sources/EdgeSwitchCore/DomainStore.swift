import Foundation
public struct UndoRecord: Codable, Equatable, Sendable {
    public var before: [HostMapping]; public var afterManagedDigest: String; public var requestID: UUID
    public init(before: [HostMapping], afterManagedDigest: String, requestID: UUID) { self.before = before; self.afterManagedDigest = afterManagedDigest; self.requestID = requestID }
}
public struct PendingConfiguration: Codable, Equatable, Sendable {
    public var request: ChangeRequest; public var domainsAfter: [DomainRecord]; public var before: [HostMapping]; public var afterManagedDigest: String
    public init(request: ChangeRequest, domainsAfter: [DomainRecord], before: [HostMapping], afterManagedDigest: String) { self.request = request; self.domainsAfter = domainsAfter; self.before = before; self.afterManagedDigest = afterManagedDigest }
}
public struct StoreSnapshot: Codable, Equatable, Sendable {
    public var version = 1; public var domains: [DomainRecord] = []; public var undo: UndoRecord?; public var pending: PendingConfiguration?
    public init() {}
}
public actor DomainStore {
    private let url: URL
    public init(directory: URL) throws {
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        url = directory.appendingPathComponent("configuration-v1.json")
    }
    public func load() throws -> StoreSnapshot {
        guard FileManager.default.fileExists(atPath: url.path) else { return StoreSnapshot() }
        let bytes = try Data(contentsOf: url); guard bytes.count <= 1_048_576 else { throw EdgeSwitchError.invalid("本地配置超过安全上限") }
        var s = try JSONDecoder().decode(StoreSnapshot.self, from: bytes)
        guard s.version == 1 else { throw EdgeSwitchError.invalid("本地配置版本不受支持，原文件已保留") }
        s.domains = try Self.validate(s.domains)
        if let pending = s.pending { _ = try HostsDocument.validateMappings(pending.request.mappings); _ = try Self.validate(pending.domainsAfter) }
        return s
    }
    public func save(_ s: StoreSnapshot) throws {
        guard s.version == 1 else { throw EdgeSwitchError.invalid("本地配置版本无效") }; _ = try Self.validate(s.domains)
        let e = JSONEncoder(); e.outputFormatting = [.prettyPrinted, .sortedKeys]; let data = try e.encode(s)
        guard data.count <= 1_048_576 else { throw EdgeSwitchError.invalid("本地配置超过安全上限") }
        try data.write(to: url, options: [.atomic]); try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
    }
    public static func validate(_ domains: [DomainRecord]) throws -> [DomainRecord] {
        guard domains.count <= ProbeLimits.maxDomains else { throw EdgeSwitchError.invalid("域名数超过 128") }
        var seen = Set<String>()
        return try domains.map { domain in
            var d = domain; d.hostname = try DomainValidator.hostname(d.hostname)
            guard seen.insert(d.hostname).inserted, d.note.utf8.count <= 2000, d.candidates.count <= ProbeLimits.maxCandidates else { throw EdgeSwitchError.invalid("域名重复、备注过长或候选过多") }
            d.settings = try d.settings.validated(); var ips = Set<String>()
            for i in d.candidates.indices {
                d.candidates[i].ip = try IPValidator.normalize(d.candidates[i].ip)
                guard ips.insert(d.candidates[i].ip).inserted else { throw EdgeSwitchError.invalid("候选 IP 重复") }
                if var result = d.candidates[i].result {
                    guard result.attempts.count <= ProbeLimits.trials else { throw EdgeSwitchError.invalid("检测记录数量异常") }
                    for a in result.attempts { for ms in [a.tcpMilliseconds, a.tlsMilliseconds, a.firstByteMilliseconds].compactMap({ $0 }) { guard ms.isFinite, ms >= 0, ms <= 60_000 else { throw EdgeSwitchError.invalid("检测指标无效") } } }
                    if result.latest.map({ Date().timeIntervalSince($0.date) > 300 }) ?? false { result.stale = true }; d.candidates[i].result = result
                }
            }
            for (ip, family) in [(d.desiredIPv4,4), (d.desiredIPv6,6)] { if let ip { let normalized = try IPValidator.normalize(ip); guard IPValidator.family(normalized) == family, ips.contains(normalized) else { throw EdgeSwitchError.invalid("用户期望的覆盖不在有效候选中") } } }
            return d
        }
    }
    public static func exportConfiguration(_ domains: [DomainRecord]) throws -> Data {
        var s = StoreSnapshot(); s.domains = try validate(domains).map { d in var copy = d; copy.desiredIPv4 = nil; copy.desiredIPv6 = nil; for i in copy.candidates.indices { copy.candidates[i].result = nil }; return copy }
        let e = JSONEncoder(); e.outputFormatting = [.prettyPrinted,.sortedKeys]; return try e.encode(s)
    }
    public static func previewImport(_ data: Data) throws -> [DomainRecord] {
        guard data.count <= 524_288 else { throw EdgeSwitchError.invalid("导入配置超过 512 KiB") }
        var s = try JSONDecoder().decode(StoreSnapshot.self, from: data)
        guard s.version == 1 else { throw EdgeSwitchError.invalid("导入版本不受支持") }
        for i in s.domains.indices {
            s.domains[i].id = UUID(); s.domains[i].desiredIPv4 = nil; s.domains[i].desiredIPv6 = nil
            for j in s.domains[i].candidates.indices { s.domains[i].candidates[j].id = UUID(); s.domains[i].candidates[j].result = nil; s.domains[i].candidates[j].source = .imported }
        }
        return try validate(s.domains) // Imported desired overrides / undo / pending are never executed.
    }
}
public struct ActivityEntry: Identifiable, Codable, Sendable {
    public var id = UUID(); public var date = Date(); public var message: String
    public init(_ message: String) { self.message = String(message.prefix(2000)) }
}
public actor ActivityLog {
    private var entries: [ActivityEntry] = []
    public init() {}
    public func append(_ message: String) { entries.append(ActivityEntry(message)); if entries.count > 500 { entries.removeFirst(entries.count-500) } }
    public func snapshot() -> [ActivityEntry] { entries }
    public func redactedExport() throws -> Data {
        // Diagnostics export timestamps/categories only; no hosts contents or network response bodies.
        let lines = entries.map { "\($0.date.ISO8601Format())\t[活动 \($0.id.uuidString.prefix(8))]" }.joined(separator:"\n")
        return Data(lines.utf8)
    }
}
