using System.Text.Json.Serialization;

namespace EdgeSwitch.Core;

public enum ProbeScheme { Https, Http }
public enum ProbeMode { Http, Websocket }
public enum CandidateSource { Manual, Dns, Imported, Cdn }
public enum LayerState { Passed, Failed, Unavailable, NotApplicable }
public enum ServiceHealth { Healthy, Redirect, Denied, RateLimited, OriginError, UnexpectedStatus, Unreachable, Cancelled }

public static class ProbeLimits
{
    public const int Concurrency = 4;
    public const int Trials = 3;
    public const int MaxCandidates = 64;
    public const int MaxDomains = 128;
    public const int MaxBodyBytes = 65_536;
    public const int MaxOutputBytes = 32_768;
    public const int ConnectTimeoutSeconds = 3;
    public const int RequestTimeoutSeconds = 10;
    public const int ResultLifetimeSeconds = 300;
    public static readonly TimeSpan ConnectTimeout = TimeSpan.FromSeconds(ConnectTimeoutSeconds);
    public static readonly TimeSpan RequestTimeout = TimeSpan.FromSeconds(RequestTimeoutSeconds);
    public static readonly TimeSpan ResultLifetime = TimeSpan.FromSeconds(ResultLifetimeSeconds);
}

public sealed record ProbeSettings
{
    // A missing mode in a pre-WebSocket Swift file means HTTP. ParseInput deliberately
    // supplies Websocket for newly entered bare hostnames instead.
    public ProbeMode Mode { get; set; } = ProbeMode.Http;
    [JsonRequired] public ProbeScheme Scheme { get; set; } = ProbeScheme.Https;
    [JsonRequired] public int Port { get; set; } = 443;
    [JsonRequired] public string Path { get; set; } = "/";
    [JsonRequired] public List<int> ExpectedStatusCodes { get; set; } = [200, 204];

    public ProbeSettings Validate() => DomainValidator.ValidateSettings(this);
    public string Url(string hostname)
    {
        var host = DomainValidator.Hostname(hostname);
        var settings = Validate();
        return $"{settings.Scheme.ToString().ToLowerInvariant()}://{host}:{settings.Port}{settings.Path}";
    }

    public bool EquivalentTo(ProbeSettings? other) => other is not null
        && Mode == other.Mode && Scheme == other.Scheme && Port == other.Port
        && string.Equals(Path, other.Path, StringComparison.Ordinal)
        && ExpectedStatusCodes is not null && other.ExpectedStatusCodes is not null
        && ExpectedStatusCodes.SequenceEqual(other.ExpectedStatusCodes);
}

public sealed record DnsMetadata
{
    [JsonRequired] public string Resolver { get; set; } = "";
    [JsonRequired] public DateTimeOffset QueriedAt { get; set; }
    [JsonRequired] public string RecordType { get; set; } = "A";
    public int? Ttl { get; set; }

    public DnsMetadata() { }
    public DnsMetadata(string resolver, DateTimeOffset queriedAt, string recordType, int? ttl)
        => (Resolver, QueriedAt, RecordType, Ttl) = (resolver, queriedAt, recordType, ttl);
}

public sealed record CdnMetadata
{
    [JsonRequired, JsonPropertyName("sourceURL")] public string SourceUrl { get; set; } = "";
    [JsonRequired] public string Cidr { get; set; } = "";
    [JsonRequired] public DateTimeOffset QueriedAt { get; set; }

    public CdnMetadata() { }
    public CdnMetadata(string sourceUrl, string cidr, DateTimeOffset queriedAt)
        => (SourceUrl, Cidr, QueriedAt) = (sourceUrl, cidr, queriedAt);
}

public sealed record ProbeAttempt
{
    [JsonRequired] public DateTimeOffset Date { get; set; } = DateTimeOffset.UtcNow;
    [JsonPropertyName("connectedIP")] public string? ConnectedIp { get; set; }
    [JsonRequired] public LayerState Tcp { get; set; } = LayerState.Unavailable;
    [JsonRequired] public LayerState Tls { get; set; } = LayerState.Unavailable;
    [JsonRequired] public LayerState Http { get; set; } = LayerState.Unavailable;
    public LayerState? WebSocket { get; set; }
    public int? StatusCode { get; set; }
    public double? TcpMilliseconds { get; set; }
    public double? TlsMilliseconds { get; set; }
    public double? FirstByteMilliseconds { get; set; }
    [JsonRequired] public ServiceHealth Health { get; set; } = ServiceHealth.Unreachable;
    public string? Error { get; set; }
    public string? RedirectHost { get; set; }
    [JsonRequired] public bool BodyTruncated { get; set; }
}

public sealed record ProbeSummary
{
    [JsonRequired] public List<ProbeAttempt> Attempts { get; set; } = [];
    [JsonRequired] public bool Stale { get; set; }
    [JsonRequired, JsonPropertyName("networkID")] public Guid NetworkId { get; set; }

    public ProbeSummary() { }
    public ProbeSummary(List<ProbeAttempt> attempts, Guid networkId, bool stale = false)
        => (Attempts, NetworkId, Stale) = (attempts, networkId, stale);

    [JsonIgnore] public int HealthyCount => Attempts.Count(a => a.Health == ServiceHealth.Healthy);
    [JsonIgnore] public double SuccessRate => Attempts.Count == 0 ? 0 : (double)HealthyCount / Attempts.Count;
    [JsonIgnore] public ProbeAttempt? Latest => Attempts.LastOrDefault();
    [JsonIgnore] public double? MedianFirstByte => Median(Attempts.Where(a => a.Health == ServiceHealth.Healthy).Select(a => a.FirstByteMilliseconds));
    [JsonIgnore] public double? MedianTcp => Median(Attempts.Where(a => a.Health == ServiceHealth.Healthy).Select(a => a.TcpMilliseconds));

    // Swift uses the upper middle sample, not the mean of two middle samples.
    private static double? Median(IEnumerable<double?> samples)
    {
        var sorted = samples.Where(v => v.HasValue).Select(v => v!.Value).Order().ToArray();
        return sorted.Length == 0 ? null : sorted[sorted.Length / 2];
    }
}

public sealed record Candidate
{
    [JsonRequired] public Guid Id { get; set; } = Guid.NewGuid();
    [JsonRequired] public string Ip { get; set; } = "";
    [JsonRequired] public CandidateSource Source { get; set; } = CandidateSource.Manual;
    [JsonRequired] public DateTimeOffset AddedAt { get; set; } = DateTimeOffset.UtcNow;
    public DnsMetadata? Dns { get; set; }
    public List<DnsMetadata>? DnsSources { get; set; }
    public CdnMetadata? Cdn { get; set; }
    public ProbeSummary? Result { get; set; }

    public Candidate() { }
    public Candidate(string ip, CandidateSource source = CandidateSource.Manual)
        => (Ip, Source) = (ip, source);
}

public sealed record DomainRecord
{
    [JsonRequired] public Guid Id { get; set; } = Guid.NewGuid();
    [JsonRequired] public string Hostname { get; set; } = "";
    [JsonRequired] public string Note { get; set; } = "";
    [JsonRequired] public ProbeSettings Settings { get; set; } = new();
    [JsonRequired] public List<Candidate> Candidates { get; set; } = [];
    [JsonPropertyName("desiredIPv4")] public string? DesiredIPv4 { get; set; }
    [JsonPropertyName("desiredIPv6")] public string? DesiredIPv6 { get; set; }

    public DomainRecord() { }
    public DomainRecord(string hostname) => Hostname = hostname;
}

public sealed record HostMapping
{
    [JsonRequired] public string Hostname { get; set; } = "";
    public string? Ipv4 { get; set; }
    public string? Ipv6 { get; set; }
    [JsonIgnore] public List<string> Addresses => new[] { Ipv4, Ipv6 }.OfType<string>().ToList();

    public HostMapping() { }
    public HostMapping(string hostname, string? ipv4 = null, string? ipv6 = null)
        => (Hostname, Ipv4, Ipv6) = (hostname, ipv4, ipv6);

    public HostMapping Validate()
    {
        var hostname = DomainValidator.Hostname(Hostname);
        var v4 = Ipv4 is null ? null : IpValidator.Normalize(Ipv4);
        var v6 = Ipv6 is null ? null : IpValidator.Normalize(Ipv6);
        if (v4 is null && v6 is null || v4 is not null && IpValidator.Family(v4) != 4
            || v6 is not null && IpValidator.Family(v6) != 6)
            throw new ValidationException("每个主机只能包含一个 IPv4 和/或一个 IPv6");
        return new HostMapping(hostname, v4, v6);
    }
}

public sealed record StoreSnapshot
{
    [JsonRequired] public int Version { get; set; } = 1;
    [JsonRequired] public List<DomainRecord> Domains { get; set; } = [];
}

internal static class ModelCopy
{
    public static ProbeSettings Settings(ProbeSettings settings) => settings with { ExpectedStatusCodes = [.. settings.ExpectedStatusCodes] };
    public static ProbeSummary Summary(ProbeSummary summary) => summary with { Attempts = summary.Attempts.Select(a => a with { }).ToList() };
    public static Candidate Candidate(Candidate candidate) => candidate with
    {
        Dns = candidate.Dns is null ? null : candidate.Dns with { },
        DnsSources = candidate.DnsSources?.Select(d => d with { }).ToList(),
        Cdn = candidate.Cdn is null ? null : candidate.Cdn with { },
        Result = candidate.Result is null ? null : Summary(candidate.Result)
    };
    public static DomainRecord Domain(DomainRecord domain) => domain with
    {
        Settings = Settings(domain.Settings),
        Candidates = domain.Candidates.Select(Candidate).ToList()
    };
    public static List<HostMapping> Mappings(IEnumerable<HostMapping> mappings) => mappings.Select(m => m with { }).ToList();
}
