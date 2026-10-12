import Foundation

public enum DiscoveryDNSSelection: String, Codable, CaseIterable, Sendable {
    case automatic, google, cloudflare
    public var label: String {
        switch self { case .automatic: return "自动多源（Google + Cloudflare）"; case .google: return "Google"; case .cloudflare: return "Cloudflare" }
    }
    public var resolvers: [DNSResolver] {
        switch self { case .automatic: return [.google, .cloudflare]; case .google: return [.google]; case .cloudflare: return [.cloudflare] }
    }
}
public enum DiscoveryPhase: Sendable { case dns, catalog }
public struct CandidateDiscoveryReport: Sendable {
    public var candidates: [Candidate]; public var warnings: [String]; public var cloudflareDetected: Bool
    public init(candidates: [Candidate], warnings: [String], cloudflareDetected: Bool) {
        self.candidates = candidates; self.warnings = warnings; self.cloudflareDetected = cloudflareDetected
    }
}
public struct CandidateDiscoveryService: Sendable {
    internal typealias FamilyQuery = @Sendable (String, String, DNSResolver, Date) async throws -> [Candidate]
    internal typealias CatalogQuery = @Sendable (DiscoveryDNSSelection) async throws -> CloudflareDirectory
    private let queryFamily: FamilyQuery
    private let catalog: CatalogQuery
    private let now: @Sendable () -> Date
    public init() {
        let dns = DNSQueryService()
        queryFamily = { try await dns.queryFamily(hostname: $0, type: $1, resolver: $2, date: $3) }
        let directory = CloudflareCatalogService()
        catalog = { try await directory.directory(selection: $0) }
        now = { Date() }
    }
    internal init(queryFamily: @escaping FamilyQuery, catalog: @escaping CatalogQuery, now: @escaping @Sendable () -> Date = { Date() }) {
        self.queryFamily = queryFamily; self.catalog = catalog; self.now = now
    }
    public func discover(hostname: String, selection: DiscoveryDNSSelection,
        progress: @escaping @Sendable (DiscoveryPhase) -> Void) async throws -> CandidateDiscoveryReport {
        let hostname = try DomainValidator.hostname(hostname)
        try Task.checkCancellation()
        progress(.dns)
        let collected = try await Self.collectDNS(hostname: hostname, selection: selection, date: now(), query: queryFamily)
        try Task.checkCancellation()
        progress(.catalog)
        var warnings = collected.warnings, candidates = collected.candidates
        var detected = false
        do {
            let directory = try await catalog(selection)
            try Task.checkCancellation()
            guard directory.isFresh(at: now()) else { throw EdgeSwitchError.unavailable("官方目录已过期或取得时间无效") }
            detected = candidates.contains { directory.contains($0.ip) }
            if detected {
                let capacity = ProbeLimits.maxCandidates - candidates.count
                let pool = directory.sample(excluding: Set(candidates.map(\.ip)), capacity: capacity)
                candidates += pool
                if capacity < 8 { warnings.append("Cloudflare 官方入口池受总计 64 个候选容量限制，本轮最多补充 \(capacity) 个；未裁剪 DNS 记录") }
            }
        } catch is CancellationError { throw CancellationError() }
        catch { try Task.checkCancellation(); warnings.append("Cloudflare 官方目录不可用，仅保留本轮 DNS 候选：\(error.localizedDescription)") }
        try Task.checkCancellation()
        return CandidateDiscoveryReport(candidates: candidates, warnings: warnings, cloudflareDetected: detected)
    }

    internal static func collectDNS(hostname: String, selection: DiscoveryDNSSelection, date: Date, query: @escaping FamilyQuery) async throws -> DNSCollection {
        let hostname = try DomainValidator.hostname(hostname)
        let requests = selection.resolvers.flatMap { resolver in ["A", "AAAA"].map { DNSFamilyRequest(resolver: resolver, type: $0) } }
        try Task.checkCancellation()
        let results = try await withThrowingTaskGroup(of: DNSFamilyResult.self) { group in
            // Only the two fixed sources and two families exist; at most four child processes.
            for (index, request) in requests.enumerated() {
                group.addTask {
                    try Task.checkCancellation()
                    do {
                        let candidates = try await query(hostname, request.type, request.resolver, date)
                        try Task.checkCancellation()
                        return DNSFamilyResult(index: index, candidates: candidates, warning: nil)
                    } catch is CancellationError { throw CancellationError() }
                    catch let error as DNSCandidateCapacityError { throw error }
                    catch {
                        try Task.checkCancellation()
                        return DNSFamilyResult(index: index, candidates: [], warning: "\(request.resolver.label) \(request.type) 获取失败：\(error.localizedDescription)")
                    }
                }
            }
            var values: [DNSFamilyResult] = []
            do { while let value = try await group.next() { try Task.checkCancellation(); values.append(value) } }
            catch { group.cancelAll(); throw error }
            return values.sorted { $0.index < $1.index }
        }
        try Task.checkCancellation()
        var candidates: [Candidate] = [], indices: [String: Int] = [:], warnings: [String] = []
        for result in results {
            if let warning = result.warning { warnings.append(warning) }
            let request = requests[result.index]
            for record in result.candidates {
                guard let ip = try? IPValidator.normalize(record.ip), IPValidator.family(ip) == (request.type == "A" ? 4 : 6) else { continue }
                var metadata = record.dns ?? DNSMetadata(resolver: request.resolver.label, queriedAt: date, recordType: request.type, ttl: nil)
                metadata.resolver = request.resolver.label; metadata.recordType = request.type
                if let ttl = metadata.ttl, ttl < 0 { metadata.ttl = nil }
                if let index = indices[ip] {
                    var sources = candidates[index].dnsSources ?? []
                    if let source = sources.firstIndex(where: { $0.resolver == metadata.resolver && $0.recordType == metadata.recordType }) {
                        let values = [sources[source].ttl, metadata.ttl].compactMap { $0 }
                        sources[source].ttl = values.min()
                    } else { sources.append(metadata) }
                    candidates[index].dnsSources = sources; candidates[index].dns = sources.first
                } else {
                    guard candidates.count < ProbeLimits.maxCandidates else { throw DNSCandidateCapacityError() }
                    indices[ip] = candidates.count
                    candidates.append(Candidate(ip: ip, source: .dns, dns: metadata, dnsSources: [metadata]))
                }
            }
        }
        guard !candidates.isEmpty else {
            let detail = warnings.isEmpty ? "所选公开 DNS 未返回支持的公网 A / AAAA 地址" : warnings.joined(separator: "；")
            throw EdgeSwitchError.unavailable("DNS 自动获取失败：\(detail)；没有生成任意兜底 IP")
        }
        return DNSCollection(candidates: candidates, warnings: warnings)
    }
}
internal struct DNSCollection: Sendable { var candidates: [Candidate]; var warnings: [String] }
private struct DNSFamilyRequest: Sendable { var resolver: DNSResolver; var type: String }
private struct DNSFamilyResult: Sendable { var index: Int; var candidates: [Candidate]; var warning: String? }
