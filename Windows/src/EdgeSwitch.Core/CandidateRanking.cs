namespace EdgeSwitch.Core;

public static class CandidateRanking
{
    /// <summary>
    /// Only this automatic round's explicit witnesses can enter the normal list.
    /// The caller owns settings/generation invalidation (DetectionContext) and must
    /// clear its witnesses when a result is replaced by an advanced-only probe.
    /// </summary>
    public static List<Candidate> Rank(DomainRecord domain, IEnumerable<string> automaticIPs, Guid networkId, DateTimeOffset now)
    {
        if (domain is null || domain.Candidates is null || domain.Candidates.Count > ProbeLimits.MaxCandidates || automaticIPs is null)
            return [];
        ProbeSettings settings;
        try { settings = domain.Settings.Validate(); }
        catch (ValidationException) { return []; }
        var automatic = new HashSet<string>(StringComparer.Ordinal);
        var witnessedCount = 0;
        foreach (var value in automaticIPs)
        {
            if (++witnessedCount > ProbeLimits.MaxCandidates) return [];
            try { automatic.Add(IpValidator.Normalize(value)); }
            catch (ValidationException) { return []; }
        }
        var eligible = new List<Candidate>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var candidate in domain.Candidates)
        {
            if (candidate is null) continue;
            string ip;
            try { ip = IpValidator.Normalize(candidate.Ip); }
            catch (ValidationException) { continue; }
            var summary = candidate.Result;
            if (!automatic.Contains(ip) || summary is null || summary.NetworkId != networkId || summary.Stale
                || summary.Attempts is null || summary.Attempts.Count is < 1 or > ProbeLimits.Trials
                || summary.Attempts.Any(a => a is null || !Enum.IsDefined(a.Health) || a.Health == ServiceHealth.Cancelled)
                || !seen.Add(ip)) continue;
            var healthy = summary.Attempts.Where(a => a.Health == ServiceHealth.Healthy).ToList();
            if (healthy.Count == 0 || healthy.Any(a => !StrictAttempt(a, settings, ip, now))) continue;
            var copy = ModelCopy.Candidate(candidate);
            copy.Ip = ip;
            eligible.Add(copy);
        }
        return eligible.OrderByDescending(c => c.Result!.SuccessRate)
            .ThenBy(c => Finite(c.Result!.MedianFirstByte))
            .ThenBy(c => Finite(c.Result!.MedianTcp))
            .ThenBy(c => c.Ip, StringComparer.Ordinal).ToList();
    }

    private static bool StrictAttempt(ProbeAttempt attempt, ProbeSettings settings, string expectedIp, DateTimeOffset now)
    {
        var age = (now - attempt.Date).TotalSeconds;
        if (age is < -ProbeLimits.ResultLifetimeSeconds or > ProbeLimits.ResultLifetimeSeconds
            || attempt.Tcp != LayerState.Passed || attempt.Http != LayerState.Passed
            || (settings.Scheme == ProbeScheme.Https ? attempt.Tls != LayerState.Passed : attempt.Tls != LayerState.NotApplicable)
            || attempt.Error is not null || attempt.StatusCode is null || attempt.ConnectedIp is null)
            return false;
        try { if (IpValidator.Normalize(attempt.ConnectedIp) != expectedIp) return false; }
        catch (ValidationException) { return false; }
        if (new[] { attempt.TcpMilliseconds, attempt.TlsMilliseconds, attempt.FirstByteMilliseconds }
            .Any(metric => metric is { } value && (!double.IsFinite(value) || value is < 0 or > 60_000))) return false;
        var status = attempt.StatusCode.Value;
        if (settings.Mode == ProbeMode.Websocket) return status == 101 && attempt.WebSocket == LayerState.Passed;
        return settings.ExpectedStatusCodes.Contains(status) && status is not (>= 300 and <= 399)
            && status is not (403 or 404 or 429 or 521 or 522 or 523 or 524 or 525 or 526);
    }

    private static double Finite(double? value) => value is { } number && double.IsFinite(number) && number >= 0
        ? number : double.PositiveInfinity;
}

/// <summary>Pure replacement: retains independent ownership and never mutates actual system state.</summary>
public static class CandidateSetUpdater
{
    public static DomainRecord ReplaceAutomatic(DomainRecord domain, IEnumerable<Candidate> candidates)
    {
        ArgumentNullException.ThrowIfNull(domain);
        if (candidates is null) throw new ValidationException("本轮自动候选无效");
        var fresh = new List<Candidate>();
        foreach (var candidate in candidates)
        {
            if (fresh.Count >= ProbeLimits.MaxCandidates) throw new ValidationException("本轮自动候选超过 64 个；原配置已保留");
            if (candidate is null || candidate.Source is not (CandidateSource.Dns or CandidateSource.Cdn))
                throw new ValidationException("自动发现仅接受 DNS 或官方入口池来源");
            fresh.Add(candidate);
        }
        // Validation also creates independent nested values, so subsequent mutation
        // cannot leak into a caller's record when a later capacity check fails.
        var original = ConfigurationStore.Validate([domain])[0];
        var incoming = ConfigurationStore.Validate([domain with { Candidates = fresh, DesiredIPv4 = null, DesiredIPv6 = null }])[0].Candidates;
        var oldByIp = original.Candidates.ToDictionary(c => c.Ip, StringComparer.Ordinal);
        var freshByIp = incoming.ToDictionary(c => c.Ip, StringComparer.Ordinal);
        var retained = new HashSet<string>(StringComparer.Ordinal);
        var output = new List<Candidate>();
        foreach (var old in original.Candidates.Where(c => c.Source is CandidateSource.Manual or CandidateSource.Imported))
        {
            var copy = ModelCopy.Candidate(old);
            if (freshByIp.TryGetValue(copy.Ip, out var found))
            {
                copy.Dns = found.Dns is null ? null : found.Dns with { };
                copy.DnsSources = found.DnsSources?.Select(source => source with { }).ToList();
                copy.Cdn = found.Cdn is null ? null : found.Cdn with { };
            }
            if (copy.Result is not null) copy.Result.Stale = true;
            output.Add(copy);
            retained.Add(copy.Ip);
        }
        foreach (var candidate in incoming)
        {
            if (retained.Contains(candidate.Ip)) continue;
            var copy = ModelCopy.Candidate(candidate);
            if (oldByIp.TryGetValue(copy.Ip, out var old))
            {
                copy.Id = old.Id;
                copy.AddedAt = old.AddedAt;
                copy.Result = old.Result is null ? null : ModelCopy.Summary(old.Result);
            }
            if (copy.Result is not null) copy.Result.Stale = true;
            output.Add(copy);
            retained.Add(copy.Ip);
        }
        if (output.Count > ProbeLimits.MaxCandidates)
            throw new ValidationException("保留手工 / 导入候选与本轮自动候选合计超过 64 个；原配置已保留，请先在高级详情整理独立候选");
        var updated = original with
        {
            Candidates = output,
            DesiredIPv4 = original.DesiredIPv4 is { } v4 && retained.Contains(v4) ? v4 : null,
            DesiredIPv6 = original.DesiredIPv6 is { } v6 && retained.Contains(v6) ? v6 : null
        };
        return ConfigurationStore.Validate([updated])[0];
    }
}
