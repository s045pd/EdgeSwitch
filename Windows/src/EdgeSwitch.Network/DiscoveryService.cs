using System.Security.Cryptography;
using EdgeSwitch.Core;

namespace EdgeSwitch.Network;

public sealed class DiscoveryService : IDiscoveryService
{
    private readonly IDnsFamilyQuery dns;
    private readonly ICloudflareDirectorySource catalog;
    private readonly Func<DateTimeOffset> now;
    private readonly Func<ulong> sampleSeed;

    public DiscoveryService()
    {
        var fetcher = new FixedHttpFetcher();
        dns = new DnsQueryService(fetcher);
        catalog = new CloudflareCatalogService(dns, fetcher);
        now = () => DateTimeOffset.UtcNow;
        sampleSeed = RandomSeed;
    }

    public DiscoveryService(IDnsFamilyQuery dns, ICloudflareDirectorySource catalog,
        Func<DateTimeOffset>? now = null, Func<ulong>? sampleSeed = null)
    {
        this.dns = dns ?? throw new ArgumentNullException(nameof(dns));
        this.catalog = catalog ?? throw new ArgumentNullException(nameof(catalog));
        this.now = now ?? (() => DateTimeOffset.UtcNow);
        this.sampleSeed = sampleSeed ?? RandomSeed;
    }

    public async Task<DiscoveryResult> DiscoverAsync(string hostname, DnsSelection selection, CancellationToken cancellationToken)
    {
        var collected = await CollectDnsAsync(hostname, selection, now(), dns, cancellationToken).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        var detected = false;
        try
        {
            var directory = await catalog.GetAsync(selection, cancellationToken).ConfigureAwait(false);
            cancellationToken.ThrowIfCancellationRequested();
            if (!directory.IsFresh(now())) throw new NetworkProtocolException("官方目录已过期或时间无效");
            // Recognition is based ONLY on this round's DNS results, never cached user candidates.
            detected = collected.Candidates.Any(c => directory.Contains(c.Ip));
            if (detected)
            {
                var capacity = ProbeLimits.MaxCandidates - collected.Candidates.Count;
                collected.Candidates.AddRange(directory.Sample(collected.Candidates.Select(c => c.Ip), capacity, sampleSeed()));
                if (capacity < 8) collected.Warnings.Add($"Cloudflare 官方入口池受总计 64 个候选限制，本轮最多补充 {capacity} 个；未裁剪 DNS 记录");
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch (Exception ex) when (IsNetworkFailure(ex))
        {
            cancellationToken.ThrowIfCancellationRequested();
            collected.Warnings.Add($"Cloudflare 官方目录不可用，仅保留本轮 DNS 候选：{NetworkErrors.Describe(ex)}");
        }
        cancellationToken.ThrowIfCancellationRequested();
        return collected with { IsCloudflare = detected };
    }

    /// <summary>Advanced refresh does not fetch, recognize or sample the CDN directory.</summary>
    public Task<DiscoveryResult> DiscoverDnsOnlyAsync(string hostname, DnsSelection selection, CancellationToken cancellationToken)
        => CollectDnsAsync(hostname, selection, now(), dns, cancellationToken);

    internal static async Task<DiscoveryResult> CollectDnsAsync(string hostname, DnsSelection selection, DateTimeOffset date,
        IDnsFamilyQuery query, CancellationToken cancellationToken)
    {
        hostname = DomainValidator.Hostname(hostname);
        DnsResolver[] resolvers = selection switch
        {
            DnsSelection.Automatic => new[] { DnsResolver.Google, DnsResolver.Cloudflare },
            DnsSelection.Google => [DnsResolver.Google],
            DnsSelection.Cloudflare => [DnsResolver.Cloudflare],
            _ => throw new ValidationException("公开 DNS 选择无效")
        };
        cancellationToken.ThrowIfCancellationRequested();
        using var siblings = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var requests = resolvers.SelectMany(r => new[] { (Resolver: r, Type: "A"), (Resolver: r, Type: "AAAA") }).ToArray();
        // Task.WhenAll preserves request ordering, regardless of completion ordering.
        var tasks = requests.Select(async request =>
        {
            try
            {
                siblings.Token.ThrowIfCancellationRequested();
                var values = await query.QueryAsync(hostname, request.Type, request.Resolver, date, siblings.Token).ConfigureAwait(false);
                siblings.Token.ThrowIfCancellationRequested();
                return (Values: values, Warning: (string?)null);
            }
            catch (DnsCapacityException) { siblings.Cancel(); throw; }
            catch (OperationCanceledException) when (siblings.IsCancellationRequested) { throw; }
            catch (Exception ex) when (IsNetworkFailure(ex))
            {
                siblings.Token.ThrowIfCancellationRequested();
                return (Values: (IReadOnlyList<Candidate>)Array.Empty<Candidate>(),
                    Warning: (string?)$"{DnsQueryService.ResolverLabel(request.Resolver)} {request.Type} 获取失败：{NetworkErrors.Describe(ex)}");
            }
        }).ToArray();
        (IReadOnlyList<Candidate> Values, string? Warning)[] results;
        try { results = await Task.WhenAll(tasks).ConfigureAwait(false); }
        catch
        {
            cancellationToken.ThrowIfCancellationRequested();
            // Fatal capacity must not be disguised as cancellation of its sibling queries.
            if (tasks.Any(t => t.Exception?.Flatten().InnerExceptions.Any(e => e is DnsCapacityException) == true))
                throw new DnsCapacityException();
            throw;
        }
        cancellationToken.ThrowIfCancellationRequested();
        var candidates = new Dictionary<string, Candidate>(StringComparer.Ordinal);
        var warnings = new List<string>();
        for (var i = 0; i < results.Length; i++)
        {
            var result = results[i];
            if (result.Warning is not null) warnings.Add(result.Warning);
            foreach (var value in result.Values)
            {
                cancellationToken.ThrowIfCancellationRequested();
                string ip;
                try { ip = IpValidator.Normalize(value.Ip); } catch (ValidationException) { continue; }
                if (IpValidator.Family(ip) != (requests[i].Type == "A" ? 4 : 6)) continue;
                var ttl = value.Dns?.Ttl;
                if (ttl < 0) ttl = null;
                var metadata = new DnsMetadata(DnsQueryService.ResolverLabel(requests[i].Resolver), date, requests[i].Type, ttl);
                if (!candidates.TryGetValue(ip, out var candidate))
                {
                    if (candidates.Count == ProbeLimits.MaxCandidates) throw new DnsCapacityException();
                    candidate = new Candidate(ip, CandidateSource.Dns) { AddedAt = date, DnsSources = [] };
                    candidates.Add(ip, candidate);
                }
                var sources = candidate.DnsSources ??= [];
                var existing = sources.FirstOrDefault(s => s.Resolver == metadata.Resolver && s.RecordType == metadata.RecordType);
                if (existing is null) sources.Add(metadata);
                else existing.Ttl = DnsQueryService.MinimumTtl(existing.Ttl, metadata.Ttl);
                candidate.Dns = sources[0] with { };
            }
        }
        if (candidates.Count == 0)
            throw new EdgeSwitchException(ErrorKind.Unavailable, "所选公开 DNS 未取得支持的公网 A / AAAA 地址；没有生成任意兜底 IP"
                + (warnings.Count == 0 ? "" : "：" + string.Join("；", warnings)));
        return new DiscoveryResult(candidates.Values.OrderBy(c => c.Ip, StringComparer.Ordinal).ToList(), warnings, false);
    }

    internal static bool IsNetworkFailure(Exception error) => error is IOException or System.Net.Sockets.SocketException
        or System.Security.Authentication.AuthenticationException or OperationCanceledException or TimeoutException or EdgeSwitchException;
    private static ulong RandomSeed() => BitConverter.ToUInt64(RandomNumberGenerator.GetBytes(sizeof(ulong)));
}
