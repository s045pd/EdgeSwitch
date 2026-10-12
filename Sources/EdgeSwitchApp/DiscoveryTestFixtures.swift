import Foundation
import EdgeSwitchCore

/// Deterministic transport evidence ONLY for --ui-testing. Normal startup never calls these.
enum DiscoveryTestFixtures {
    static var slow:Bool { CommandLine.arguments.contains("--discovery-slow-fixture") }
    static var allFailed:Bool { CommandLine.arguments.contains("--discovery-all-failed-fixture") }
    static var applied:Bool { CommandLine.arguments.contains("--discovery-applied-fixture") }
    /// Immutable, in-memory readback/preview fixture. NEVER a file or privileged write.
    static func appliedDocument() throws -> HostsDocument {
        try HostsDocument(data:Data("\(HostsDocument.begin)\n\(HostsDocument.appID)\n104.19.1.1\tedgeswitch-check.example\n\(HostsDocument.end)\n".utf8))
    }
    static func appliedSnapshot() throws -> StoreSnapshot {
        var snapshot = StoreSnapshot(), domain = DomainRecord(hostname:"edgeswitch-check.example")
        domain.settings.mode = .websocket; domain.settings.path = "/ws"
        domain.candidates = [Candidate(ip:"104.19.1.1",source:.dns)]; domain.desiredIPv4 = "104.19.1.1"
        snapshot.domains = [domain]
        snapshot.undo = UndoRecord(before:[],afterManagedDigest:try appliedDocument().state.managedDigest,requestID:UUID())
        return snapshot
    }
    static func discover(hostname:String,selection:DiscoveryDNSSelection,progress:@Sendable(DiscoveryPhase)->Void) async throws -> CandidateDiscoveryReport {
        _ = try DomainValidator.hostname(hostname)
        progress(.dns); try await Task.sleep(nanoseconds:slow ? 8_000_000_000 : 120_000_000)
        progress(.catalog); try await Task.sleep(nanoseconds:120_000_000)
        let metadata = selection.resolvers.map { DNSMetadata(resolver:$0.label,queriedAt:Date(),recordType:"A",ttl:300) }
        var dns = Candidate(ip:"104.16.1.1",source:.dns,dns:metadata.first); dns.dnsSources = metadata
        var good = Candidate(ip:"104.17.1.1",source:.cdn)
        good.cdn = CDNMetadata(sourceURL:"https://api.cloudflare.com/client/v4/ips",cidr:"104.16.0.0/13",queriedAt:Date())
        var failed = Candidate(ip:"104.18.1.1",source:.cdn); failed.cdn = good.cdn
        return CandidateDiscoveryReport(candidates:[dns,good,failed],warnings:[],cloudflareDetected:true)
    }
    static func probe(hostname:String,candidates:[Candidate],settings:ProbeSettings,networkID:UUID,progress:@Sendable(Int,Int)->Void) async throws -> [String:ProbeSummary] {
        _ = try DomainValidator.hostname(hostname); _ = try settings.validated()
        let total = candidates.count * ProbeLimits.trials; progress(0,total)
        var result:[String:ProbeSummary] = [:],done = 0
        for candidate in candidates {
            var attempts:[ProbeAttempt] = []
            for _ in 0..<ProbeLimits.trials {
                try await Task.sleep(nanoseconds:slow ? 700_000_000 : 40_000_000)
                attempts.append(attempt(ip:candidate.ip,settings:settings)); done += 1; progress(done,total)
            }
            result[candidate.ip] = ProbeSummary(attempts:attempts,networkID:networkID)
        }
        return result
    }
    static func attempt(ip:String,settings:ProbeSettings) -> ProbeAttempt {
        var a = ProbeAttempt(); a.connectedIP = ip; a.tcp = .passed; a.http = .passed
        a.tls = settings.scheme == .https ? .passed : .notApplicable
        a.webSocket = settings.mode == .websocket ? .passed : nil
        a.statusCode = settings.mode == .websocket ? 101 : settings.expectedStatusCodes.first
        a.tcpMilliseconds = 12; a.tlsMilliseconds = settings.scheme == .https ? 25 : nil
        a.firstByteMilliseconds = ip == "104.17.1.1" ? 95 : 50; a.health = .healthy
        if allFailed || ip == "104.18.1.1" { a.tls = .failed; a.health = .unreachable; a.webSocket = .failed; a.error = "隔离测试：证书核验失败" }
        return a
    }
}
