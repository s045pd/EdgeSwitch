using System.Globalization;
using System.Net;
using System.Text.Json;
using EdgeSwitch.Core;

namespace EdgeSwitch.Network;

/// <summary>A validated directory, not a baked-in candidate list. Instances are immutable.</summary>
public sealed class CloudflareDirectory
{
    public const string Endpoint = "https://api.cloudflare.com/client/v4/ips";
    public static readonly TimeSpan MaximumAge = TimeSpan.FromHours(24);
    private readonly CatalogCidr[] ranges;
    public DateTimeOffset QueriedAt { get; }

    private CloudflareDirectory(DateTimeOffset queriedAt, CatalogCidr[] ranges)
        => (QueriedAt, this.ranges) = (queriedAt, ranges);

    public static CloudflareDirectory Decode(byte[] body, DateTimeOffset queriedAt)
    {
        using var document = BoundedJson.Parse(body);
        var root = document.RootElement;
        if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("success", out var success)
            || success.ValueKind != JsonValueKind.True || !root.TryGetProperty("result", out var result)
            || result.ValueKind != JsonValueKind.Object)
            throw new NetworkProtocolException("Cloudflare 官方目录成功状态或格式无效");
        var all = ParseFamily(result, "ipv4_cidrs", 4).Concat(ParseFamily(result, "ipv6_cidrs", 6)).ToArray();
        if (all.Select(c => c.Canonical).Distinct(StringComparer.Ordinal).Count() != all.Length)
            throw new NetworkProtocolException("Cloudflare 官方目录包含重复 CIDR");
        return new CloudflareDirectory(queriedAt, all);
    }

    private static IEnumerable<CatalogCidr> ParseFamily(JsonElement value, string property, int family)
    {
        if (!value.TryGetProperty(property, out var entries) || entries.ValueKind != JsonValueKind.Array
            || entries.GetArrayLength() is < 1 or > 64)
            throw new NetworkProtocolException("Cloudflare 官方目录条目数量或类型无效");
        foreach (var entry in entries.EnumerateArray())
        {
            if (entry.ValueKind != JsonValueKind.String) throw new NetworkProtocolException("官方目录 CIDR 类型无效");
            yield return new CatalogCidr(entry.GetString()!, family);
        }
    }

    public bool IsFresh(DateTimeOffset date)
    {
        var age = date - QueriedAt;
        return age >= TimeSpan.Zero && age < MaximumAge;
    }

    public bool Contains(string ip)
    {
        try
        {
            ip = IpValidator.Normalize(ip);
            var address = IPAddress.Parse(ip).GetAddressBytes();
            return ranges.Any(r => r.Contains(address));
        }
        catch (ValidationException) { return false; }
    }

    /// <summary>Bounded local arithmetic only: <= 6 IPv4 + 2 IPv6, no enumeration or network scan.</summary>
    public List<Candidate> Sample(IEnumerable<string> excluding, int capacity, ulong seed)
    {
        ArgumentNullException.ThrowIfNull(excluding);
        if (capacity <= 0) return [];
        capacity = Math.Min(capacity, ProbeLimits.MaxCandidates);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var entry in excluding)
        {
            try { seen.Add(IpValidator.Normalize(entry)); } catch (ValidationException) { }
        }
        var result = new List<Candidate>();
        foreach (var (family, quota) in new[] { (4, 6), (6, 2) })
        {
            var matching = ranges.Where(r => r.Family == family).ToArray();
            var count = 0;
            for (var attempt = 0; attempt < matching.Length * quota * 4 && count < quota && result.Count < capacity; attempt++)
            {
                var range = matching[attempt % matching.Length];
                var ip = range.Member(Mixed(unchecked(seed + (ulong)attempt + (ulong)family * 1_000_003)));
                if (ip is null || !seen.Add(ip)) continue;
                result.Add(new Candidate(ip, CandidateSource.Cdn)
                { AddedAt = QueriedAt, Cdn = new CdnMetadata(Endpoint, range.Canonical, QueriedAt) });
                count++;
            }
        }
        return result;
    }

    private static ulong Mixed(ulong input)
    {
        unchecked
        {
            var x = input + 0x9e3779b97f4a7c15;
            x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9;
            x = (x ^ (x >> 27)) * 0x94d049bb133111eb;
            return x ^ (x >> 31);
        }
    }

    private sealed class CatalogCidr
    {
        public string Canonical { get; }
        public int Family { get; }
        private readonly int prefix;
        private readonly byte[] network;

        public CatalogCidr(string input, int family)
        {
            var parts = input.Split('/');
            if (parts.Length != 2 || !int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out prefix)
                || prefix.ToString(CultureInfo.InvariantCulture) != parts[1]
                || (family == 4 ? prefix is < 8 or > 30 : prefix is < 19 or > 64))
                throw new NetworkProtocolException("官方目录 CIDR 前缀无效");
            string address;
            try { address = IpValidator.Normalize(parts[0]); }
            catch (ValidationException) { throw new NetworkProtocolException("官方目录 CIDR 不是公网地址"); }
            if (IpValidator.Family(address) != family || $"{address}/{prefix}" != input)
                throw new NetworkProtocolException("官方目录 CIDR 不是规范、同族地址");
            network = IPAddress.Parse(address).GetAddressBytes();
            if (!network.AsSpan().SequenceEqual(Mask(network, prefix)))
                throw new NetworkProtocolException("官方目录 CIDR 含非零主机位");
            var last = Last(network, prefix);
            try { _ = IpValidator.Normalize(new IPAddress(last).ToString()); }
            catch (ValidationException) { throw new NetworkProtocolException("官方目录 CIDR 覆盖非公网地址"); }
            foreach (var raw in Reserved(family))
            {
                var pair = raw.Split('/');
                var lower = IPAddress.Parse(pair[0]).GetAddressBytes();
                var upper = Last(lower, int.Parse(pair[1], CultureInfo.InvariantCulture));
                if (Compare(last, lower) >= 0 && Compare(upper, network) >= 0)
                    throw new NetworkProtocolException("官方目录 CIDR 跨越保留地址");
            }
            Canonical = input;
            Family = family;
        }

        public bool Contains(byte[] address) => address.Length == network.Length
            && Mask(address, prefix).AsSpan().SequenceEqual(network);

        public string? Member(ulong seed)
        {
            var bytes = (byte[])network.Clone();
            if (Family == 4)
            {
                var hostMask = (1UL << (32 - prefix)) - 1;
                ulong value = 0;
                foreach (var part in network) value = (value << 8) | part;
                value += 1 + seed % (hostMask - 1); // never network or broadcast
                for (var i = 0; i < 4; i++) bytes[i] = (byte)(value >> ((3 - i) * 8));
            }
            else
            {
                // All supported prefixes <= /64: a nonzero low 64-bit offset is contained.
                var offset = seed == 0 ? 1UL : seed;
                for (var i = 8; i < 16; i++) bytes[i] = (byte)(offset >> ((15 - i) * 8));
            }
            try
            {
                var ip = IpValidator.Normalize(new IPAddress(bytes).ToString());
                return Contains(bytes) ? ip : null;
            }
            catch (ValidationException) { return null; }
        }

        private static byte[] Mask(byte[] bytes, int prefix)
        {
            var result = new byte[bytes.Length];
            for (var i = 0; i < bytes.Length; i++)
            {
                var bits = Math.Clamp(prefix - i * 8, 0, 8);
                result[i] = (byte)(bytes[i] & (bits == 0 ? 0 : 255 << (8 - bits)));
            }
            return result;
        }
        private static byte[] Last(byte[] bytes, int prefix)
        {
            var mask = Mask(Enumerable.Repeat((byte)255, bytes.Length).ToArray(), prefix);
            return bytes.Select((b, i) => (byte)(b | ~mask[i])).ToArray();
        }
        private static int Compare(byte[] left, byte[] right) => left.AsSpan().SequenceCompareTo(right);
        private static string[] Reserved(int family) => family == 4
            ? ["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
                "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15",
                "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/3"]
            : ["2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20"];
    }
}

/// <summary>Process-memory-only cache. No user hostnames, stale fallback, disk or timers.</summary>
public sealed class CloudflareCatalogCache
{
    internal static readonly CloudflareCatalogCache Shared = new();
    internal readonly SemaphoreSlim FetchLock = new(1, 1);
    private readonly object gate = new();
    private CloudflareDirectory? value;
    internal CloudflareDirectory? Fresh(DateTimeOffset date)
    {
        lock (gate)
        {
            if (value is not null && value.IsFresh(date)) return value;
            value = null;
            return null;
        }
    }
    internal void Store(CloudflareDirectory directory) { lock (gate) value = directory; }
}

public sealed class CloudflareCatalogService : ICloudflareDirectorySource
{
    private readonly IDnsFamilyQuery dns;
    private readonly IFixedHttpFetcher fetcher;
    private readonly CloudflareCatalogCache cache;
    private readonly Func<DateTimeOffset> now;

    public CloudflareCatalogService() : this(new DnsQueryService(), new FixedHttpFetcher()) { }
    public CloudflareCatalogService(IDnsFamilyQuery dns, IFixedHttpFetcher fetcher,
        CloudflareCatalogCache? cache = null, Func<DateTimeOffset>? now = null)
    {
        this.dns = dns ?? throw new ArgumentNullException(nameof(dns));
        this.fetcher = fetcher ?? throw new ArgumentNullException(nameof(fetcher));
        this.cache = cache ?? CloudflareCatalogCache.Shared;
        this.now = now ?? (() => DateTimeOffset.UtcNow);
    }

    public async Task<CloudflareDirectory> GetAsync(DnsSelection selection, CancellationToken cancellationToken)
    {
        if (!Enum.IsDefined(selection)) throw new ValidationException("公开 DNS 选择无效");
        cancellationToken.ThrowIfCancellationRequested();
        await cache.FetchLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            cancellationToken.ThrowIfCancellationRequested();
            var cached = cache.Fresh(now());
            if (cached is not null) return cached;
            var bootstrap = await DiscoveryService.CollectDnsAsync("api.cloudflare.com", selection, now(), dns, cancellationToken).ConfigureAwait(false);
            // Only this selected DoH bootstrap's addresses. IPv4 first, stable order,
            // at most two complete HTTPS attempts even if many addresses were returned.
            var addresses = bootstrap.Candidates.Select(c => c.Ip).Distinct(StringComparer.Ordinal)
                .OrderBy(IpValidator.Family).ThenBy(ip => ip, StringComparer.Ordinal).Take(2).ToArray();
            var errors = new List<string>();
            foreach (var ip in addresses)
            {
                cancellationToken.ThrowIfCancellationRequested();
                try
                {
                    var body = await fetcher.FetchAsync(new FixedHttpsRequest("api.cloudflare.com", ip,
                        "/client/v4/ips", "application/json"), cancellationToken).ConfigureAwait(false);
                    cancellationToken.ThrowIfCancellationRequested();
                    var directory = CloudflareDirectory.Decode(body, now());
                    cache.Store(directory);
                    return directory;
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
                catch (Exception ex) when (DiscoveryService.IsNetworkFailure(ex))
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    errors.Add(NetworkErrors.Describe(ex));
                }
            }
            throw new IOException("官方目录的至多两次固定 IP HTTPS 获取失败：" + string.Join("；", errors));
        }
        finally { cache.FetchLock.Release(); }
    }
}
