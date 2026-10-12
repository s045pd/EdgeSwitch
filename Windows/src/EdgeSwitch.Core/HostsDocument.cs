using System.Security.Cryptography;
using System.Text;

namespace EdgeSwitch.Core;

/// <summary>
/// Pure byte-preserving EdgeSwitch v1 hosts transformation. It never opens a path.
/// Unmanaged bytes are opaque except for conflict detection; no newline/encoding
/// normalization is applied to them.
/// </summary>
public sealed class HostsDocument
{
    public const int MaximumBytes = 1_048_576;
    public const string Begin = "# BEGIN EdgeSwitch Managed Hosts v1";
    public const string End = "# END EdgeSwitch Managed Hosts v1";
    public const string AppId = "# app=com.edgeswitch.app";
    public const string Separator = "# EdgeSwitch separator-added=1";
    public const string SeparatorPrefix = "# EdgeSwitch separator-prefix-sha256=";
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);
    private readonly byte[] original;
    private readonly List<HostMapping> mappings;
    private readonly (int Start, int End)? blockRange;
    private readonly int managedBlockStart;
    private readonly int bomLength;

    public string Newline { get; }
    public List<HostMapping> Mappings => ModelCopy.Mappings(mappings);
    public ManagedState State => new(Digest(original), Mappings, Digest(Encoding.UTF8.GetBytes(MappingText(mappings))));

    public HostsDocument(byte[] data)
    {
        if (data is null || data.Length > MaximumBytes || data.Contains((byte)0))
            throw new ValidationException("hosts 不是受支持的有界 UTF-8 文本");
        try { _ = StrictUtf8.GetString(data); }
        catch (DecoderFallbackException) { throw new ValidationException("hosts 不是受支持的有界 UTF-8 文本"); }
        original = (byte[])data.Clone();
        bomLength = data.AsSpan().StartsWith(new byte[] { 0xef, 0xbb, 0xbf }) ? 3 : 0;
        var lines = ReadLines(original);
        var firstEnding = lines.FirstOrDefault(line => line.Ending > 0)?.Ending;
        Newline = firstEnding == 2 ? "\r\n" : "\n";
        var markers = lines.Select((line, index) => (line, index))
            .Where(x => x.line.Text.Contains("EdgeSwitch Managed Hosts", StringComparison.Ordinal)).ToList();
        if (markers.Any(x => x.line.Text != Begin && x.line.Text != End))
            throw new ValidationException("本应用 hosts 标记损坏或版本未知；已停止写入");
        if (markers.Count == 0) { mappings = []; return; }
        if (markers.Count != 2 || markers[0].line.Text != Begin || markers[1].line.Text != End
            || markers[1].index <= markers[0].index)
            throw new ValidationException("本应用 hosts 标记重复、不完整或顺序错误");
        var first = markers[0].index;
        var last = markers[1].index;
        if (last - first < 2 || lines[first + 1].Text != AppId)
            throw new ValidationException("管理区块缺少稳定应用标识");
        var parsed = new Dictionary<string, HostMapping>(StringComparer.Ordinal);
        var addedSeparator = false;
        string? prefixDigest = null;
        for (var i = first + 2; i < last; i++)
        {
            var line = lines[i];
            var middleIndex = i - first - 1;
            if (line.Text == Separator)
            {
                if (middleIndex != 1 || addedSeparator) throw new ValidationException("分隔标记损坏");
                addedSeparator = true;
                continue;
            }
            if (line.Text.StartsWith(SeparatorPrefix, StringComparison.Ordinal))
            {
                var digest = line.Text[SeparatorPrefix.Length..];
                if (!addedSeparator || middleIndex != 2 || !RequestValidator.IsDigest(digest))
                    throw new ValidationException("分隔符所有权摘要损坏");
                prefixDigest = digest;
                continue;
            }
            var fields = line.Text.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
            if (fields.Length != 2) throw new ValidationException("管理区块存在未知/损坏内容");
            var ip = IpValidator.Normalize(fields[0]);
            var hostname = DomainValidator.Hostname(fields[1]);
            if (ip != fields[0] || hostname != fields[1]) throw new ValidationException("管理规则不是规范格式");
            if (!parsed.TryGetValue(hostname, out var mapping)) mapping = new HostMapping(hostname);
            if (IpValidator.Family(ip) == 4)
            {
                if (mapping.Ipv4 is not null) throw new ValidationException("管理区块重复 IPv4 规则");
                mapping.Ipv4 = ip;
            }
            else
            {
                if (mapping.Ipv6 is not null) throw new ValidationException("管理区块重复 IPv6 规则");
                mapping.Ipv6 = ip;
            }
            parsed[hostname] = mapping;
            if (parsed.Count > ProbeLimits.MaxDomains) throw new ValidationException("管理主机数超过 128");
        }
        // A BOM is a document prefix, never owned by the managed block.
        var lower = lines[first].Start + (first == 0 ? bomLength : 0);
        managedBlockStart = lower;
        if (addedSeparator)
        {
            if (first == 0 || lines[first - 1].Ending == 0) throw new ValidationException("拥有的换行分隔符缺失");
            if (prefixDigest is null) throw new ValidationException("分隔符缺少所有权摘要");
            // The separator belongs to us only if the preceding original bytes
            // still match. Otherwise an editor's new newline must be preserved.
            // A pre-existing final CR followed by our LF looks like a two-byte
            // CRLF after insertion. The digest determines ownership, not the
            // combined line-ending width: that original CR is never ours.
            for (var length = lines[first - 1].Ending; length >= 1; length--)
            {
                var candidate = managedBlockStart - length;
                if (Digest(original.AsSpan(0, candidate).ToArray()) != prefixDigest) continue;
                lower = candidate;
                break;
            }
        }
        blockRange = (lower, lines[last].End);
        mappings = parsed.Values.OrderBy(m => m.Hostname, StringComparer.Ordinal).ToList();
    }

    public static string Digest(byte[] data)
    {
        ArgumentNullException.ThrowIfNull(data);
        return Convert.ToHexStringLower(SHA256.HashData(data));
    }

    public byte[] Replace(IEnumerable<HostMapping> input)
    {
        var desired = ValidateMappings(input);
        CheckConflicts(desired.Select(m => m.Hostname).ToHashSet(StringComparer.Ordinal));
        if (desired.SequenceEqual(mappings)) return (byte[])original.Clone();
        var range = blockRange ?? (original.Length, original.Length);
        var prefix = original.AsSpan(0, range.Item1);
        var suffix = original.AsSpan(range.Item2);
        ReadOnlySpan<byte> ownedSeparator = blockRange.HasValue
            ? original.AsSpan(range.Item1, managedBlockStart - range.Item1)
            : ReadOnlySpan<byte>.Empty;
        if (desired.Count == 0)
        {
            // External text appended after the block must remain on its own line.
            // Retain our real separator bytes when removing them would join the
            // original no-LF prefix to that text. If the suffix begins with its
            // own newline, it already provides the required boundary.
            var separator = NeedsOutsideSeparator(prefix, suffix)
                ? ownedSeparator
                : ReadOnlySpan<byte>.Empty;
            return Concat(prefix, separator, suffix);
        }
        var needsSeparator = prefix.Length > bomLength && prefix[^1] != 10;
        var text = new StringBuilder();
        // Keep the owned boundary's exact bytes across replacement rounds too.
        // In particular a final original CR plus our LF must not acquire an
        // additional CR merely because the parsed document's first ending is CRLF.
        if (needsSeparator) text.Append(ownedSeparator.IsEmpty ? Newline : StrictUtf8.GetString(ownedSeparator));
        text.Append(Begin).Append(Newline).Append(AppId).Append(Newline);
        if (needsSeparator)
            text.Append(Separator).Append(Newline).Append(SeparatorPrefix).Append(Digest(prefix.ToArray())).Append(Newline);
        foreach (var mapping in desired)
            foreach (var ip in mapping.Addresses)
                text.Append(ip).Append('\t').Append(mapping.Hostname).Append(Newline);
        text.Append(End).Append(Newline);
        return Concat(prefix, Encoding.UTF8.GetBytes(text.ToString()), suffix);
    }

    public ChangePreview Preview(ChangeRequest request)
    {
        var validated = RequestValidator.Validate(request);
        var state = State;
        if (validated.ExpectedDigest != state.Digest)
            throw new EdgeSwitchException(ErrorKind.VersionConflict, "hosts 已被外部修改，请重新读取并预览；没有覆盖外部更改");
        var after = new HostsDocument(Replace(validated.Mappings)).Mappings;
        var oldLines = MappingText(mappings).Split('\n', StringSplitOptions.RemoveEmptyEntries).ToHashSet(StringComparer.Ordinal);
        var newLines = MappingText(after).Split('\n', StringSplitOptions.RemoveEmptyEntries).ToHashSet(StringComparer.Ordinal);
        var removed = oldLines.Except(newLines).Order(StringComparer.Ordinal).Select(line => "- " + line);
        var added = newLines.Except(oldLines).Order(StringComparer.Ordinal).Select(line => "+ " + line);
        return new ChangePreview(validated, state, after, string.Join('\n', removed.Concat(added)));
    }

    public static List<HostMapping> ValidateMappings(IEnumerable<HostMapping> input)
    {
        if (input is null) throw new ValidationException("管理映射不能为空");
        var validated = new List<HostMapping>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var mapping in input)
        {
            if (mapping is null) throw new ValidationException("管理映射无效");
            if (validated.Count >= ProbeLimits.MaxDomains) throw new ValidationException("管理主机数超过 128");
            var normalized = mapping.Validate();
            if (!seen.Add(normalized.Hostname)) throw new ValidationException("同一主机名存在重复映射");
            validated.Add(normalized);
        }
        return validated.OrderBy(m => m.Hostname, StringComparer.Ordinal).ToList();
    }

    public static string MappingText(IEnumerable<HostMapping> input) => string.Join('\n', input
        .OrderBy(m => m.Hostname, StringComparer.Ordinal)
        .SelectMany(m => m.Addresses.Select(ip => $"{ip}\t{m.Hostname}")));

    private void CheckConflicts(HashSet<string> hosts)
    {
        if (hosts.Count == 0) return;
        if (blockRange is { } range)
        {
            // These spans were separated by complete managed lines in the real
            // file. Never concatenate them for lexical scanning: a prefix comment
            // without LF would otherwise hide a conflicting appended rule.
            CheckOutsideLines(original.AsSpan(0, managedBlockStart), hosts, stripBom: true);
            CheckOutsideLines(original.AsSpan(range.End), hosts, stripBom: false);
        }
        else CheckOutsideLines(original, hosts, stripBom: true);
    }

    private static void CheckOutsideLines(ReadOnlySpan<byte> outside, HashSet<string> hosts, bool stripBom)
    {
        var text = StrictUtf8.GetString(outside);
        if (stripBom && text.StartsWith('\uFEFF')) text = text[1..];
        foreach (var line in text.Split('\n'))
        {
            var content = line.Split('#', 2)[0];
            var fields = content.Split([' ', '\t', '\r'], StringSplitOptions.RemoveEmptyEntries);
            foreach (var host in fields.Skip(1))
            {
                var normalized = host.ToLowerInvariant().Trim('.');
                if (hosts.Contains(normalized))
                    throw new EdgeSwitchException(ErrorKind.Conflict, $"{normalized} 在本应用区块外已有 hosts 映射。请自行检查冲突，本应用不会改写外部规则");
            }
        }
    }

    private bool NeedsOutsideSeparator(ReadOnlySpan<byte> prefix, ReadOnlySpan<byte> suffix) =>
        prefix.Length > bomLength && prefix[^1] != 10 && !suffix.IsEmpty
        && suffix[0] != 10 && !(suffix.Length >= 2 && suffix[0] == 13 && suffix[1] == 10);

    private static byte[] Concat(ReadOnlySpan<byte> prefix, ReadOnlySpan<byte> block, ReadOnlySpan<byte> suffix)
    {
        var length = checked(prefix.Length + block.Length + suffix.Length);
        if (length > MaximumBytes) throw new ValidationException("变更后的 hosts 超过 1 MiB 安全上限");
        var output = new byte[length];
        prefix.CopyTo(output);
        block.CopyTo(output.AsSpan(prefix.Length));
        suffix.CopyTo(output.AsSpan(prefix.Length + block.Length));
        return output;
    }

    private sealed record Line(string Text, int Start, int End, int Ending);
    private List<Line> ReadLines(byte[] bytes)
    {
        var lines = new List<Line>();
        var start = 0;
        for (var i = 0; i < bytes.Length; i++)
        {
            if (bytes[i] != 10) continue;
            var cr = i > start && bytes[i - 1] == 13;
            var textStart = start == 0 ? bomLength : start;
            var textEnd = cr ? i - 1 : i;
            lines.Add(new Line(StrictUtf8.GetString(bytes.AsSpan(textStart, textEnd - textStart)), start, i + 1, cr ? 2 : 1));
            start = i + 1;
        }
        if (start < bytes.Length)
        {
            var textStart = start == 0 ? bomLength : start;
            lines.Add(new Line(StrictUtf8.GetString(bytes.AsSpan(textStart)), start, bytes.Length, 0));
        }
        return lines;
    }
}
