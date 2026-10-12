import Foundation
public enum CandidateRanker {
    /// Strict normal-route list. The App further restricts this input to this round's automatic
    /// witnesses and current networkID; this pure ranker validates transport/mode evidence.
    public static func ranked(from candidates: [Candidate], settings: ProbeSettings) -> [Candidate] {
        guard (try? settings.validated()) != nil else { return [] }
        let now = Date()
        return candidates.compactMap { candidate -> Candidate? in
            guard let ip = try? IPValidator.normalize(candidate.ip), let summary = candidate.result,
                  !summary.stale, (1...ProbeLimits.trials).contains(summary.attempts.count) else { return nil }
            let healthy = summary.attempts.filter { $0.health == .healthy }
            guard !healthy.isEmpty, healthy.allSatisfy({ attempt in
                let age = now.timeIntervalSince(attempt.date)
                guard age.isFinite, age >= -300, age <= 300, eligible(attempt, scheme: settings.scheme),
                      attempt.connectedIP.flatMap(canonicalObservedAddress) == ip,
                      let status = attempt.statusCode, attempt.error == nil else { return false }
                if settings.mode == .websocket { return status == 101 && attempt.webSocket == .passed }
                return settings.expectedStatusCodes.contains(status) && !(300...399).contains(status)
                    && ![403, 404, 429, 521, 522, 523, 524, 525, 526].contains(status)
            }) else { return nil }
            var copy = candidate; copy.ip = ip; return copy
        }.sorted(by: ordered)
    }
    /// A recommendation never writes hosts and never promotes stale or TLS-invalid evidence.
    public static func recommended(from candidates: [Candidate], scheme: ProbeScheme) -> Candidate? {
        candidates.filter { candidate in
            guard let summary = candidate.result, !summary.stale, !summary.attempts.isEmpty else { return false }
            return summary.attempts.contains { eligible($0, scheme: scheme) }
                && summary.attempts.filter { $0.health == .healthy }.allSatisfy { eligible($0, scheme: scheme) }
        }.sorted(by: ordered).first
    }
    private static func ordered(_ left: Candidate, _ right: Candidate) -> Bool {
        guard let l = left.result, let r = right.result else { return false }
        if l.successRate != r.successRate { return l.successRate > r.successRate }
        let lf = finite(l.medianFirstByte), rf = finite(r.medianFirstByte)
        if lf != rf { return lf < rf }
        let lt = finite(l.medianTCP), rt = finite(r.medianTCP)
        if lt != rt { return lt < rt }
        return left.ip < right.ip
    }
    private static func eligible(_ attempt: ProbeAttempt, scheme: ProbeScheme) -> Bool {
        attempt.health == .healthy && attempt.tcp == .passed && attempt.http == .passed
            && (scheme == .https ? attempt.tls == .passed : attempt.tls == .notApplicable)
    }
    private static func finite(_ value: Double?) -> Double {
        guard let value, value.isFinite, value >= 0 else { return .infinity }; return value
    }
}
