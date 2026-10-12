using System.Text.Json.Serialization;

namespace EdgeSwitch.Core;

public enum ErrorKind { Invalid, Conflict, VersionConflict, Permission, Unavailable, Io, Uncertain }

public class EdgeSwitchException : Exception
{
    public ErrorKind Kind { get; }
    public EdgeSwitchException(ErrorKind kind, string message) : base(message) => Kind = kind;
    public EdgeSwitchException(ErrorKind kind, string message, Exception innerException) : base(message, innerException) => Kind = kind;
}

public sealed class ValidationException : EdgeSwitchException
{
    public ValidationException(string message) : base(ErrorKind.Invalid, message) { }
}

public sealed record ParsedDomain
{
    public string Hostname { get; set; } = "";
    public ProbeSettings Settings { get; set; } = new();
    public ParsedDomain() { }
    public ParsedDomain(string hostname, ProbeSettings settings) => (Hostname, Settings) = (hostname, settings);
}

public sealed record ManagedState
{
    [JsonRequired] public string Digest { get; set; } = "";
    [JsonRequired] public List<HostMapping> Mappings { get; set; } = [];
    [JsonRequired] public string ManagedDigest { get; set; } = "";
    public ManagedState() { }
    public ManagedState(string digest, List<HostMapping> mappings, string managedDigest)
        => (Digest, Mappings, ManagedDigest) = (digest, mappings, managedDigest);
}

public enum ChangeAction { Apply, Restore, Undo }
public sealed record ChangeRequest
{
    [JsonRequired] public int Version { get; set; } = 1;
    [JsonRequired] public Guid Id { get; set; } = Guid.NewGuid();
    [JsonRequired] public string ExpectedDigest { get; set; } = "";
    [JsonRequired] public List<HostMapping> Mappings { get; set; } = [];
    [JsonRequired] public ChangeAction Action { get; set; } = ChangeAction.Apply;

    public ChangeRequest() { }
    public ChangeRequest(string expectedDigest, List<HostMapping> mappings, ChangeAction action = ChangeAction.Apply)
        => (ExpectedDigest, Mappings, Action) = (expectedDigest, mappings, action);
}

public sealed record ChangePreview
{
    [JsonRequired] public ChangeRequest Request { get; set; } = new();
    [JsonRequired] public ManagedState Before { get; set; } = new();
    [JsonRequired] public List<HostMapping> After { get; set; } = [];
    [JsonRequired] public string Diff { get; set; } = "";
    public ChangePreview() { }
    public ChangePreview(ChangeRequest request, ManagedState before, List<HostMapping> after, string diff)
        => (Request, Before, After, Diff) = (request, before, after, diff);
}

public sealed record ChangeReceipt
{
    [JsonRequired] public Guid Id { get; set; }
    [JsonRequired] public ManagedState State { get; set; } = new();
    [JsonRequired] public bool Written { get; set; }
    [JsonRequired] public bool ReadbackVerified { get; set; }
    public string? Warning { get; set; }
    public ChangeReceipt() { }
    public ChangeReceipt(Guid id, ManagedState state, bool written, bool readbackVerified, string? warning = null)
        => (Id, State, Written, ReadbackVerified, Warning) = (id, state, written, readbackVerified, warning);
}

public enum WriterStatus { Committed, NotWritten, Uncertain, Cancelled }
public sealed record WriterResult
{
    [JsonRequired] public WriterStatus Status { get; set; } = WriterStatus.Uncertain;
    public ChangeReceipt? Receipt { get; set; }
    public string? Error { get; set; }
    public WriterResult() { }
    public WriterResult(WriterStatus status, ChangeReceipt? receipt = null, string? error = null)
        => (Status, Receipt, Error) = (status, receipt, error);
}

public static class RequestValidator
{
    public const int MaximumRequestBytes = 65_536;
    public const int MaximumReplyBytes = 524_288;

    public static bool IsDigest(string? value) => value is { Length: 64 }
        && value.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f');

    public static ChangeRequest Validate(ChangeRequest request)
    {
        if (request is null || request.Version != 1 || request.Id == Guid.Empty
            || !IsDigest(request.ExpectedDigest) || !Enum.IsDefined(request.Action)
            || request.Mappings is null)
            throw new ValidationException("请求版本、标识、摘要或动作无效");
        return request with { Mappings = HostsDocument.ValidateMappings(request.Mappings) };
    }
}

public enum DnsSelection { Automatic, Google, Cloudflare }
public sealed record DiscoveryResult
{
    public List<Candidate> Candidates { get; set; } = [];
    public List<string> Warnings { get; set; } = [];
    public bool IsCloudflare { get; set; }
    public DiscoveryResult() { }
    public DiscoveryResult(List<Candidate> candidates, List<string> warnings, bool isCloudflare)
        => (Candidates, Warnings, IsCloudflare) = (candidates, warnings, isCloudflare);
}

public interface IDiscoveryService
{
    Task<DiscoveryResult> DiscoverAsync(string hostname, DnsSelection selection, CancellationToken cancellationToken);
}

public interface IProbeService
{
    Task<ProbeSummary> ProbeAsync(string hostname, string ip, ProbeSettings settings, Guid networkId, CancellationToken cancellationToken);
}

/// <summary>Captures immutable identity, settings and network generation for late-result isolation.</summary>
public sealed class DetectionContext
{
    private readonly Guid domainId;
    private readonly string hostname;
    private readonly ProbeSettings settings;
    private readonly Guid networkId;

    public DetectionContext(DomainRecord domain, Guid networkId)
    {
        ArgumentNullException.ThrowIfNull(domain);
        domainId = domain.Id;
        hostname = domain.Hostname;
        settings = ModelCopy.Settings(domain.Settings);
        this.networkId = networkId;
    }

    public bool IsCurrent(DomainRecord? domain, Guid networkId) => domain is not null
        && this.networkId == networkId && domainId == domain.Id
        && string.Equals(hostname, domain.Hostname, StringComparison.Ordinal)
        && settings.EquivalentTo(domain.Settings);
}
