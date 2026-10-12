using System.Text.Json;
using EdgeSwitch.Core;

namespace EdgeSwitch.Network;

public sealed class DnsQueryService : IDnsFamilyQuery
{
    private readonly IFixedHttpFetcher fetcher;

    public DnsQueryService() : this(new FixedHttpFetcher()) { }
    public DnsQueryService(IFixedHttpFetcher fetcher) => this.fetcher = fetcher ?? throw new ArgumentNullException(nameof(fetcher));

    public async Task<IReadOnlyList<Candidate>> QueryAsync(string hostname, string recordType, DnsResolver resolver,
        DateTimeOffset queriedAt, CancellationToken cancellationToken)
    {
        hostname = DomainValidator.Hostname(hostname);
        ValidateType(recordType);
        var endpoint = Endpoint(resolver);
        cancellationToken.ThrowIfCancellationRequested();
        var request = new FixedHttpsRequest(endpoint.Hostname, endpoint.Ip,
            $"{endpoint.Path}?name={Uri.EscapeDataString(hostname)}&type={recordType}", "application/dns-json");
        var bytes = await fetcher.FetchAsync(request, cancellationToken).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        return Decode(bytes, hostname, recordType, resolver, queriedAt);
    }

    public static string ResolverLabel(DnsResolver resolver) => Endpoint(resolver).Label;

    private static (string Hostname, string Ip, string Path, string Label) Endpoint(DnsResolver resolver) => resolver switch
    {
        DnsResolver.Google => ("dns.google", "8.8.8.8", "/resolve", "Google DoH（8.8.8.8）"),
        DnsResolver.Cloudflare => ("cloudflare-dns.com", "1.1.1.1", "/dns-query", "Cloudflare DoH（1.1.1.1）"),
        _ => throw new ValidationException("仅支持 Google / Cloudflare 公开 DNS")
    };

    /// <summary>Bounded DNS JSON parser. Only the requested name or its CNAME chain can contribute addresses.</summary>
    public static IReadOnlyList<Candidate> Decode(byte[] body, string hostname, string recordType,
        DnsResolver resolver, DateTimeOffset queriedAt)
    {
        hostname = DomainValidator.Hostname(hostname);
        ValidateType(recordType);
        var label = ResolverLabel(resolver);
        using var document = BoundedJson.Parse(body);
        var root = document.RootElement;
        if (root.ValueKind != JsonValueKind.Object || RequiredInt(root, "Status") != 0)
            throw new NetworkProtocolException("公开 DNS 查询未成功");
        if (root.TryGetProperty("TC", out var tc) && tc.ValueKind != JsonValueKind.Null)
        {
            if (tc.ValueKind is not (JsonValueKind.True or JsonValueKind.False) || tc.GetBoolean())
                throw new NetworkProtocolException("公开 DNS 回答被截断或标志无效");
        }
        var wanted = recordType == "A" ? 1 : 28;
        if (root.TryGetProperty("Question", out var questions) && questions.ValueKind != JsonValueKind.Null)
        {
            if (questions.ValueKind != JsonValueKind.Array || questions.GetArrayLength() != 1)
                throw new NetworkProtocolException("公开 DNS 回答问题数量无效");
            var question = questions[0];
            if (RequiredInt(question, "type") != wanted || NormalizeName(RequiredString(question, "name")) != hostname)
                throw new NetworkProtocolException("公开 DNS 回答问题与请求不符");
        }

        var answers = new List<Answer>();
        if (root.TryGetProperty("Answer", out var entries) && entries.ValueKind != JsonValueKind.Null)
        {
            if (entries.ValueKind != JsonValueKind.Array) throw new NetworkProtocolException("DNS 回答不是数组");
            if (entries.GetArrayLength() > 128) throw new DnsCapacityException();
            foreach (var entry in entries.EnumerateArray())
            {
                int? ttl = null;
                if (entry.ValueKind != JsonValueKind.Object) throw new NetworkProtocolException("DNS 回答格式无效");
                if (entry.TryGetProperty("TTL", out var ttlValue) && ttlValue.ValueKind != JsonValueKind.Null)
                {
                    if (ttlValue.ValueKind != JsonValueKind.Number || !ttlValue.TryGetInt32(out var value)) throw new NetworkProtocolException("DNS TTL 无效");
                    if (value >= 0) ttl = value;
                }
                answers.Add(new Answer(RequiredString(entry, "name"), RequiredInt(entry, "type"),
                    ttl, RequiredString(entry, "data")));
            }
        }

        var reachable = new Dictionary<string, int?>(StringComparer.Ordinal) { [hostname] = null };
        // Bound both chain expansion and TTL propagation, including cyclic/duplicate CNAMEs.
        for (var pass = 0; pass < 32; pass++)
        {
            var changed = false;
            foreach (var answer in answers.Where(a => a.Type == 5))
            {
                var name = NormalizeName(answer.Name);
                var target = NormalizeName(answer.Data);
                if (name is null || target is null || !reachable.TryGetValue(name, out var previous)) continue;
                var ttl = MinimumTtl(previous, answer.Ttl);
                if (!reachable.TryGetValue(target, out var old)) { reachable[target] = ttl; changed = true; }
                else if (MinimumTtl(old, ttl) != old) { reachable[target] = MinimumTtl(old, ttl); changed = true; }
            }
            if (!changed) break;
        }

        var records = new Dictionary<string, Candidate>(StringComparer.Ordinal);
        foreach (var answer in answers.Where(a => a.Type == wanted))
        {
            var name = NormalizeName(answer.Name);
            if (name is null || !reachable.TryGetValue(name, out var chainTtl)) continue;
            string ip;
            try { ip = IpValidator.Normalize(answer.Data); } catch (ValidationException) { continue; }
            if (IpValidator.Family(ip) != (wanted == 1 ? 4 : 6)) continue;
            var ttl = MinimumTtl(chainTtl, answer.Ttl);
            if (records.TryGetValue(ip, out var existing)) existing.Dns!.Ttl = MinimumTtl(existing.Dns.Ttl, ttl);
            else
            {
                if (records.Count == ProbeLimits.MaxCandidates) throw new DnsCapacityException();
                records.Add(ip, new Candidate(ip, CandidateSource.Dns)
                { AddedAt = queriedAt, Dns = new DnsMetadata(label, queriedAt, recordType, ttl) });
            }
        }
        return records.Values.OrderBy(c => c.Ip, StringComparer.Ordinal).ToArray();
    }

    internal static int? MinimumTtl(int? left, int? right) => left.HasValue && right.HasValue ? Math.Min(left.Value, right.Value) : left ?? right;
    private static string? NormalizeName(string value) { try { return DomainValidator.Hostname(value); } catch (ValidationException) { return null; } }
    private static void ValidateType(string value) { if (value is not ("A" or "AAAA")) throw new ValidationException("只支持 A / AAAA 查询"); }
    private static int RequiredInt(JsonElement value, string name)
    {
        if (value.ValueKind != JsonValueKind.Object || !value.TryGetProperty(name, out var child)
            || child.ValueKind != JsonValueKind.Number || !child.TryGetInt32(out var number))
            throw new NetworkProtocolException("DNS JSON 整数字段无效");
        return number;
    }
    private static string RequiredString(JsonElement value, string name)
    {
        if (value.ValueKind != JsonValueKind.Object || !value.TryGetProperty(name, out var child)
            || child.ValueKind != JsonValueKind.String) throw new NetworkProtocolException("DNS JSON 字符串字段无效");
        return child.GetString()!;
    }
    private sealed record Answer(string Name, int Type, int? Ttl, string Data);
}

internal static class BoundedJson
{
    public static JsonDocument Parse(byte[] body)
    {
        if (body is null || body.Length is 0 or > ProbeLimits.MaxBodyBytes) throw new NetworkProtocolException("JSON 响应超出大小限制");
        JsonDocument document;
        try { document = JsonDocument.Parse(body, new JsonDocumentOptions { MaxDepth = 32 }); }
        catch (JsonException) { throw new NetworkProtocolException("JSON 响应无法解析"); }
        try { RejectDuplicateProperties(document.RootElement); return document; }
        catch { document.Dispose(); throw; }
    }

    private static void RejectDuplicateProperties(JsonElement value)
    {
        if (value.ValueKind == JsonValueKind.Object)
        {
            var names = new HashSet<string>(StringComparer.Ordinal);
            foreach (var property in value.EnumerateObject())
            {
                if (!names.Add(property.Name)) throw new NetworkProtocolException("JSON 含重复字段");
                RejectDuplicateProperties(property.Value);
            }
        }
        else if (value.ValueKind == JsonValueKind.Array)
            foreach (var entry in value.EnumerateArray()) RejectDuplicateProperties(entry);
    }
}
