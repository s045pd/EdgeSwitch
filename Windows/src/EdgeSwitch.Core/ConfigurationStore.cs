using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace EdgeSwitch.Core;

public static class EdgeJson
{
    public static readonly DateTimeOffset SwiftEpoch = new(2001, 1, 1, 0, 0, 0, TimeSpan.Zero);
    public static JsonSerializerOptions Options { get; } = CreateOptions();

    private static JsonSerializerOptions CreateOptions()
    {
        var options = new JsonSerializerOptions
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
            PropertyNameCaseInsensitive = false,
            DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
            MaxDepth = 32,
            WriteIndented = true,
            NumberHandling = JsonNumberHandling.Strict,
            AllowTrailingCommas = false,
            ReadCommentHandling = JsonCommentHandling.Disallow
        };
        options.Converters.Add(new JsonStringEnumConverter(JsonNamingPolicy.CamelCase, allowIntegerValues: false));
        options.Converters.Add(new SwiftDateConverter());
        options.MakeReadOnly(populateMissingResolver: true);
        return options;
    }

    public static byte[] Serialize<T>(T value) => JsonSerializer.SerializeToUtf8Bytes(value, Options);

    public static T Deserialize<T>(ReadOnlySpan<byte> bytes)
    {
        // System.Text.Json normally takes the last duplicate field. Reject ambiguity
        // for portable input and for shared use by bounded privileged IPC readers.
        using var document = JsonDocument.Parse(bytes.ToArray(), new JsonDocumentOptions { MaxDepth = 32 });
        RejectDuplicateProperties(document.RootElement);
        return JsonSerializer.Deserialize<T>(bytes, Options) ?? throw new JsonException("JSON 根对象不能为空");
    }

    private static void RejectDuplicateProperties(JsonElement element)
    {
        if (element.ValueKind == JsonValueKind.Object)
        {
            var names = new HashSet<string>(StringComparer.Ordinal);
            foreach (var property in element.EnumerateObject())
            {
                if (!names.Add(property.Name)) throw new JsonException("JSON 对象含重复字段");
                RejectDuplicateProperties(property.Value);
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            foreach (var child in element.EnumerateArray()) RejectDuplicateProperties(child);
        }
    }

    private sealed class SwiftDateConverter : JsonConverter<DateTimeOffset>
    {
        public override DateTimeOffset Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
        {
            if (reader.TokenType != JsonTokenType.Number || !reader.TryGetDouble(out var seconds) || !double.IsFinite(seconds))
                throw new JsonException("日期必须是自 2001-01-01 UTC 起的有限秒数");
            try
            {
                var ticks = checked((long)Math.Round(seconds * TimeSpan.TicksPerSecond, MidpointRounding.ToEven));
                return SwiftEpoch.AddTicks(ticks);
            }
            catch (Exception error) when (error is OverflowException or ArgumentOutOfRangeException)
            { throw new JsonException("日期超出支持范围", error); }
        }

        public override void Write(Utf8JsonWriter writer, DateTimeOffset value, JsonSerializerOptions options)
            => writer.WriteNumberValue((value.ToUniversalTime() - SwiftEpoch).TotalSeconds);
    }
}

/// <summary>Ordinary-permission configuration only. No system override or transaction state lives here.</summary>
public sealed class ConfigurationStore
{
    public const int MaximumLocalBytes = 1_048_576;
    public const int MaximumImportBytes = 524_288;
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);
    private readonly string directory;
    private readonly string path;
    private readonly object gate = new();

    public ConfigurationStore(string directory)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(directory);
        this.directory = Path.GetFullPath(directory);
        Directory.CreateDirectory(this.directory);
        path = Path.Combine(this.directory, "configuration-v1.json");
    }

    public StoreSnapshot Load()
    {
        lock (gate)
        {
            // File.Exists masks access-denied and invalid paths; catch only true absence.
            byte[] bytes;
            try
            {
                using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
                if (stream.Length > MaximumLocalBytes) throw new ValidationException("本地配置超过安全上限");
                using var buffer = new MemoryStream();
                var chunk = new byte[8192];
                int read;
                while ((read = stream.Read(chunk)) > 0)
                {
                    if (buffer.Length + read > MaximumLocalBytes) throw new ValidationException("本地配置超过安全上限");
                    buffer.Write(chunk, 0, read);
                }
                bytes = buffer.ToArray();
            }
            catch (FileNotFoundException) { return new StoreSnapshot(); }
            var snapshot = EdgeJson.Deserialize<StoreSnapshot>(bytes);
            if (snapshot.Version != 1) throw new ValidationException("本地配置版本不受支持，原文件已保留");
            return snapshot with { Domains = Validate(snapshot.Domains) };
        }
    }

    public void Save(StoreSnapshot snapshot)
    {
        if (snapshot is null || snapshot.Version != 1) throw new ValidationException("本地配置版本无效");
        var validated = snapshot with { Domains = Validate(snapshot.Domains) };
        var bytes = EdgeJson.Serialize(validated);
        if (bytes.Length > MaximumLocalBytes) throw new ValidationException("本地配置超过安全上限");
        lock (gate)
        {
            var temporary = Path.Combine(directory, ".configuration-" + Guid.NewGuid().ToString("N") + ".tmp");
            try
            {
                using (var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None, 8192, FileOptions.WriteThrough))
                {
                    stream.Write(bytes);
                    stream.Flush(flushToDisk: true);
                }
                // A same-directory rename replaces the file atomically. Never truncate the
                // existing configuration before all serialization and validation succeeds.
                File.Move(temporary, path, overwrite: true);
            }
            finally
            {
                try { File.Delete(temporary); }
                catch (IOException) { /* Preserve the primary save error; task-owned temp may remain. */ }
                catch (UnauthorizedAccessException) { /* No deletion of any existing user configuration. */ }
            }
        }
    }

    public static List<DomainRecord> Validate(IEnumerable<DomainRecord> domains, DateTimeOffset? now = null)
    {
        if (domains is null) throw new ValidationException("域名列表无效");
        var time = now ?? DateTimeOffset.UtcNow;
        var result = new List<DomainRecord>();
        var seenHosts = new HashSet<string>(StringComparer.Ordinal);
        var seenDomainIds = new HashSet<Guid>();
        foreach (var domain in domains)
        {
            if (result.Count >= ProbeLimits.MaxDomains) throw new ValidationException("域名数超过 128");
            if (domain is null || domain.Id == Guid.Empty || !seenDomainIds.Add(domain.Id)) throw new ValidationException("域名标识无效或重复");
            var host = DomainValidator.Hostname(domain.Hostname);
            if (!seenHosts.Add(host) || !BoundedString(domain.Note, 2000) || domain.Candidates is null || domain.Candidates.Count > ProbeLimits.MaxCandidates)
                throw new ValidationException("域名重复、备注过长或候选过多");
            var settings = DomainValidator.ValidateSettings(domain.Settings);
            var candidates = new List<Candidate>();
            var ips = new HashSet<string>(StringComparer.Ordinal);
            var ids = new HashSet<Guid>();
            foreach (var candidate in domain.Candidates)
            {
                if (candidate is null || candidate.Id == Guid.Empty || !ids.Add(candidate.Id) || !Enum.IsDefined(candidate.Source))
                    throw new ValidationException("候选标识或来源无效");
                var ip = IpValidator.Normalize(candidate.Ip);
                if (!ips.Add(ip)) throw new ValidationException("候选 IP 重复");
                ValidateMetadata(candidate);
                var summary = ValidateSummary(candidate.Result, time);
                candidates.Add(candidate with
                {
                    Ip = ip,
                    Dns = candidate.Dns is null ? null : candidate.Dns with { },
                    DnsSources = candidate.DnsSources?.Select(d => d with { }).ToList(),
                    Cdn = candidate.Cdn is null ? null : candidate.Cdn with { },
                    Result = summary
                });
            }
            string? ValidateDesired(string? value, int family)
            {
                if (value is null) return null;
                var normalized = IpValidator.Normalize(value);
                if (IpValidator.Family(normalized) != family || !ips.Contains(normalized))
                    throw new ValidationException("用户期望的覆盖不在有效候选中");
                return normalized;
            }
            result.Add(domain with
            {
                Hostname = host,
                Settings = settings,
                Candidates = candidates,
                DesiredIPv4 = ValidateDesired(domain.DesiredIPv4, 4),
                DesiredIPv6 = ValidateDesired(domain.DesiredIPv6, 6)
            });
        }
        return result;
    }

    public static byte[] Export(IEnumerable<DomainRecord> domains)
    {
        var clean = Validate(domains).Select(domain => domain with
        {
            DesiredIPv4 = null,
            DesiredIPv6 = null,
            Candidates = domain.Candidates.Select(candidate => candidate with { Result = null }).ToList()
        }).ToList();
        var bytes = EdgeJson.Serialize(new StoreSnapshot { Domains = clean });
        if (bytes.Length > MaximumImportBytes) throw new ValidationException("便携配置超过 512 KiB；请减少候选或备注后导出");
        return bytes;
    }

    public static List<DomainRecord> PreviewImport(byte[] bytes)
    {
        if (bytes is null || bytes.Length > MaximumImportBytes) throw new ValidationException("导入配置超过 512 KiB");
        var snapshot = EdgeJson.Deserialize<StoreSnapshot>(bytes);
        if (snapshot.Version != 1) throw new ValidationException("导入版本不受支持");
        if (snapshot.Domains is null || snapshot.Domains.Count > ProbeLimits.MaxDomains) throw new ValidationException("导入域名列表无效或超过 128");
        var sanitized = new List<DomainRecord>();
        foreach (var domain in snapshot.Domains)
        {
            if (domain is null || domain.Candidates is null || domain.Candidates.Count > ProbeLimits.MaxCandidates)
                throw new ValidationException("导入候选列表无效或超过 64");
            var candidates = new List<Candidate>();
            foreach (var candidate in domain.Candidates)
            {
                if (candidate is null) throw new ValidationException("导入候选无效");
                candidates.Add(candidate with { Id = Guid.NewGuid(), Result = null, Source = CandidateSource.Imported });
            }
            sanitized.Add(domain with { Id = Guid.NewGuid(), DesiredIPv4 = null, DesiredIPv6 = null, Candidates = candidates });
        }
        // StoreSnapshot has no undo/pending fields. Import only previews configuration;
        // neither an imported desired address nor any transaction object is actionable.
        return Validate(sanitized);
    }

    private static void ValidateMetadata(Candidate candidate)
    {
        static void Dns(DnsMetadata? dns)
        {
            if (dns is null || !BoundedString(dns.Resolver, 256) || dns.RecordType is not ("A" or "AAAA") || dns.Ttl < 0)
                throw new ValidationException("DNS 来源元数据无效");
        }
        if (candidate.Dns is not null) Dns(candidate.Dns);
        if (candidate.DnsSources is not null)
        {
            if (candidate.DnsSources.Count > 128) throw new ValidationException("DNS 来源数量异常");
            foreach (var dns in candidate.DnsSources) Dns(dns);
        }
        if (candidate.Cdn is { } cdn && (!BoundedString(cdn.SourceUrl, 2048) || !BoundedString(cdn.Cidr, 128)))
            throw new ValidationException("入口池来源元数据无效");
    }

    private static ProbeSummary? ValidateSummary(ProbeSummary? summary, DateTimeOffset now)
    {
        if (summary is null) return null;
        if (summary.Attempts is null || summary.Attempts.Count > ProbeLimits.Trials) throw new ValidationException("检测记录数量异常");
        foreach (var attempt in summary.Attempts)
        {
            if (attempt is null || !Enum.IsDefined(attempt.Health) || !Enum.IsDefined(attempt.Tcp)
                || !Enum.IsDefined(attempt.Tls) || !Enum.IsDefined(attempt.Http)
                || attempt.WebSocket is { } ws && !Enum.IsDefined(ws)
                || attempt.StatusCode is { } status && status is < 100 or > 599
                || attempt.Error is not null && !BoundedString(attempt.Error, 2000)
                || attempt.ConnectedIp is not null && !BoundedString(attempt.ConnectedIp, 64)
                || attempt.RedirectHost is not null && !BoundedString(attempt.RedirectHost, 253))
                throw new ValidationException("检测记录无效");
            foreach (var metric in new[] { attempt.TcpMilliseconds, attempt.TlsMilliseconds, attempt.FirstByteMilliseconds })
                if (metric is { } value && (!double.IsFinite(value) || value is < 0 or > 60_000))
                    throw new ValidationException("检测指标无效");
        }
        var copy = ModelCopy.Summary(summary);
        if (copy.Latest is { } latest && Math.Abs((now - latest.Date).TotalSeconds) > ProbeLimits.ResultLifetimeSeconds) copy.Stale = true;
        return copy;
    }

    private static bool BoundedString(string? value, int maximumBytes)
    {
        if (value is null) return false;
        try { return StrictUtf8.GetByteCount(value) <= maximumBytes; }
        catch (EncoderFallbackException) { return false; }
    }
}
