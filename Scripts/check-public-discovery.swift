import Foundation
import EdgeSwitchCore

/// Read-only integration check. Fixed PUBLIC endpoint only; no user node/configuration/helper.
@main struct PublicDiscoveryCheck {
    struct Report:Codable {
        var hostname:String, path:String, testedAt:Date, cloudflareDetected:Bool
        var dnsCount:Int, poolIPv4Count:Int, poolIPv6Count:Int
        var candidates:[Candidate], recommended:[String], warnings:[String]
        var hostsBefore:String, hostsAfter:String
    }
    static func main() async {
        let before = (try? Data(contentsOf:URL(fileURLWithPath:"/private/etc/hosts"))).map(HostsDocument.digest) ?? "unreadable"
        do { try await run(before:before) }
        catch {
            let after = (try? Data(contentsOf:URL(fileURLWithPath:"/private/etc/hosts"))).map(HostsDocument.digest) ?? "unreadable"
            let failure = ["hostname":"www.cloudflare.com","status":"failed","error":error.localizedDescription,
                "hostsBefore":before,"hostsAfter":after,"testedAt":ISO8601DateFormatter().string(from:Date())]
            if let data = try? JSONSerialization.data(withJSONObject:failure,options:[.prettyPrinted,.sortedKeys]) {
                try? data.write(to:URL(fileURLWithPath:"Evidence/Discovery/public-discovery-failure.json"),options:.atomic)
            }
            print("PUBLIC discovery check failed: \(error.localizedDescription)")
            print("hosts comparison: \(before != "unreadable" && before == after ? "unchanged" : "unavailable or external change")")
            exit(1)
        }
    }
    static func run(before:String) async throws {
        let hostname = "www.cloudflare.com"
        let discovery = CandidateDiscoveryService()
        let found = try await discovery.discover(hostname:hostname,selection:.automatic) { phase in
            print("PUBLIC check phase: \(phase == .dns ? "DNS" : "official catalog")")
        }
        print("PUBLIC check: \(found.candidates.count) automatically discovered candidates; starting strict HTTPS tests")
        var settings = ProbeSettings(); settings.path = "/cdn-cgi/trace"; settings.expectedStatusCodes = [200]
        let network = UUID()
        let results = try await ConnectivityProbe().probeAll(hostname:hostname,candidates:found.candidates,settings:settings,networkID:network) { done,total in
            print("PUBLIC check: \(done)/\(total) bounded attempts")
        }
        let measured = found.candidates.map { input -> Candidate in var candidate = input; candidate.result = results[input.ip]; return candidate }
        let after = HostsDocument.digest(try Data(contentsOf:URL(fileURLWithPath:"/private/etc/hosts")))
        guard before == after else { throw EdgeSwitchError.conflict("hosts changed externally during the read-only check; do not claim preservation") }
        let report = Report(hostname:hostname,path:settings.path,testedAt:Date(),cloudflareDetected:found.cloudflareDetected,
            dnsCount:measured.filter { $0.source == .dns }.count,
            poolIPv4Count:measured.filter { $0.source == .cdn && IPValidator.family($0.ip) == 4 }.count,
            poolIPv6Count:measured.filter { $0.source == .cdn && IPValidator.family($0.ip) == 6 }.count,
            candidates:measured,recommended:CandidateRanker.ranked(from:measured,settings:settings).map(\.ip),warnings:found.warnings,hostsBefore:before,hostsAfter:after)
        let encoder = JSONEncoder(); encoder.outputFormatting = [.prettyPrinted,.sortedKeys]; encoder.dateEncodingStrategy = .iso8601
        try encoder.encode(report).write(to:URL(fileURLWithPath:"Evidence/Discovery/public-discovery-report.json"),options:.atomic)
        print("PUBLIC check complete: DNS=\(report.dnsCount), pool=\(report.poolIPv4Count)v4+\(report.poolIPv6Count)v6, strictly healthy=\(report.recommended.count), hosts unchanged")
        print("This is a public HTTPS check, NOT a user WebSocket node or proxy-account authentication check.")
    }
}
