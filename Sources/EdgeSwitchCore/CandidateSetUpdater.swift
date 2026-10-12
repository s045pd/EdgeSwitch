import Foundation

/// Pure local snapshot transformation. It has no hosts, helper, actual-state, undo, or pending
/// access. A capacity/validation error leaves the caller's original DomainRecord untouched.
public enum CandidateSetUpdater {
    public static func replacingAutomatic(in domain: DomainRecord, with candidates: [Candidate]) throws -> DomainRecord {
        guard candidates.count <= ProbeLimits.maxCandidates else { throw EdgeSwitchError.invalid("本轮自动候选超过 64 个；原配置已保留") }
        var oldByIP: [String: Candidate] = [:], freshByIP: [String: Candidate] = [:], freshOrder: [String] = []
        for candidate in domain.candidates {
            let ip = try IPValidator.normalize(candidate.ip)
            guard oldByIP[ip] == nil else { throw EdgeSwitchError.invalid("原配置含重复候选；未替换配置") }
            var copy = candidate; copy.ip = ip; oldByIP[ip] = copy
        }
        for candidate in candidates {
            guard candidate.source == .dns || candidate.source == .cdn else { throw EdgeSwitchError.invalid("自动发现仅接受 DNS 或官方入口池来源") }
            let ip = try IPValidator.normalize(candidate.ip)
            guard freshByIP[ip] == nil else { throw EdgeSwitchError.invalid("本轮自动候选重复；未替换配置") }
            var copy = candidate; copy.ip = ip; freshByIP[ip] = copy; freshOrder.append(ip)
        }
        var updated = domain, output: [Candidate] = [], retained = Set<String>()
        for candidate in domain.candidates where candidate.source == .manual || candidate.source == .imported {
            let ip = try IPValidator.normalize(candidate.ip)
            var copy = oldByIP[ip]!
            if let fresh = freshByIP[ip] {
                // Independent ownership/provenance and stable ID are preserved, while this
                // round's automatic witness replaces obsolete network metadata on overlap.
                copy.dns = fresh.dns; copy.dnsSources = fresh.dnsSources; copy.cdn = fresh.cdn
            }
            copy.result?.stale = true
            output.append(copy); retained.insert(ip)
        }
        for ip in freshOrder where !retained.contains(ip) {
            var copy = freshByIP[ip]!
            if let old = oldByIP[ip] {
                copy.id = old.id; copy.addedAt = old.addedAt; copy.result = old.result
            }
            // Newly injected results are not current evidence either; discovery never promotes
            // health. Existing evidence is retained only as explicitly stale advanced history.
            copy.result?.stale = true
            output.append(copy); retained.insert(ip)
        }
        guard output.count <= ProbeLimits.maxCandidates else {
            throw EdgeSwitchError.invalid("保留手工 / 导入候选与本轮自动候选合计超过 64 个；原配置已保留，请先在高级详情整理独立候选")
        }
        updated.candidates = output
        if let desired = updated.desiredIPv4, !retained.contains((try? IPValidator.normalize(desired)) ?? desired) { updated.desiredIPv4 = nil }
        if let desired = updated.desiredIPv6, !retained.contains((try? IPValidator.normalize(desired)) ?? desired) { updated.desiredIPv6 = nil }
        return try DomainStore.validate([updated])[0]
    }
}
