using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace EdgeSwitch.Core;

public static class DomainValidator
{
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    public static string Hostname(string input)
    {
        if (string.IsNullOrEmpty(input) || input.Any(c => c <= 32 || c >= 127))
            throw new ValidationException("域名必须是 ASCII 或合法 punycode");
        var hostname = input.ToLowerInvariant();
        if (hostname.EndsWith(".", StringComparison.Ordinal)) hostname = hostname[..^1];
        var labels = hostname.Split('.');
        if (hostname.Length > 253 || labels.Length < 2 || hostname.All(c => c is >= '0' and <= '9' or '.'))
            throw new ValidationException("请输入完整主机名，不接受 IP、通配符或单标签名称");
        foreach (var label in labels)
        {
            if (label.Length is < 1 or > 63 || !IsAlphanumeric(label[0]) || !IsAlphanumeric(label[^1])
                || !label.All(c => IsAlphanumeric(c) || c == '-')
                || label.Length >= 4 && label[2] == '-' && label[3] == '-' && !label.StartsWith("xn--", StringComparison.Ordinal))
                throw new ValidationException("域名标签无效");
            if (label.StartsWith("xn--", StringComparison.Ordinal)) ValidatePunycode(label[4..]);
        }
        return hostname;
    }

    /// <summary>Parse without URI normalization rewriting escaped paths or dot segments.</summary>
    public static ParsedDomain ParseInput(string input)
    {
        if (string.IsNullOrEmpty(input) || input.Length > 2048 || input.Any(c => c <= 32 || c >= 127) || input.Contains('\\'))
            throw new ValidationException("请输入不含空格/控制字符的 ASCII 域名或合法 punycode；本版不转换 Unicode IDNA");
        var schemeEnd = input.IndexOf("://", StringComparison.Ordinal);
        if (schemeEnd < 0)
            return new ParsedDomain(Hostname(input), new ProbeSettings { Mode = ProbeMode.Websocket });

        var schemeText = input[..schemeEnd].ToLowerInvariant();
        if (schemeText is not ("http" or "https" or "ws" or "wss") || input.Contains('#'))
            throw new ValidationException("仅接受无凭据、无片段的 HTTP(S) / WS(S) URL");
        var remainder = input[(schemeEnd + 3)..];
        var delimiter = remainder.IndexOfAny(['/', '?']);
        var authority = delimiter < 0 ? remainder : remainder[..delimiter];
        var path = delimiter < 0 ? "/" : remainder[delimiter..];
        if (authority.Length == 0 || authority.Contains('@'))
            throw new ValidationException("仅接受无凭据、无片段的 HTTP(S) / WS(S) URL");
        if (path.StartsWith('?')) path = "/" + path;
        var secure = schemeText is "https" or "wss";
        var port = secure ? 443 : 80;
        var colon = authority.IndexOf(':');
        var host = authority;
        if (colon >= 0)
        {
            host = authority[..colon];
            var portText = authority[(colon + 1)..];
            if (portText.Length < 1 || !portText.All(c => c is >= '0' and <= '9')
                || !int.TryParse(portText, NumberStyles.None, CultureInfo.InvariantCulture, out port) || port is < 1 or > 65535)
                throw new ValidationException("URL 端口无效");
        }
        var settings = new ProbeSettings
        {
            Scheme = secure ? ProbeScheme.Https : ProbeScheme.Http,
            Mode = schemeText is "ws" or "wss" ? ProbeMode.Websocket : ProbeMode.Http,
            Port = port,
            Path = path
        }.Validate();
        return new ParsedDomain(Hostname(host), settings);
    }

    internal static ProbeSettings ValidateSettings(ProbeSettings settings)
    {
        if (settings is null || !Enum.IsDefined(settings.Mode) || !Enum.IsDefined(settings.Scheme)
            || settings.Port is < 1 or > 65535 || settings.Path is null || !settings.Path.StartsWith('/')
            || settings.Path.Contains('#') || settings.Path.Contains('\\') || settings.ExpectedStatusCodes is null
            || settings.ExpectedStatusCodes.Count is < 1 or > 20 || settings.ExpectedStatusCodes.Any(s => s is < 100 or > 599))
            throw new ValidationException("检测端口、路径或健康状态码无效");
        try
        {
            if (StrictUtf8.GetByteCount(settings.Path) > 2048
                || settings.Path.EnumerateRunes().Any(r => IsControl(r) || Rune.IsWhiteSpace(r)))
                throw new ValidationException("检测端口、路径或健康状态码无效");
            var decoded = PercentDecode(settings.Path);
            if (decoded.EnumerateRunes().Any(IsControl)) throw new ValidationException("检测路径含编码控制字符");
        }
        catch (EncoderFallbackException) { throw new ValidationException("检测路径含无效 Unicode"); }
        catch (DecoderFallbackException) { throw new ValidationException("检测路径百分号编码无效"); }
        return ModelCopy.Settings(settings);
    }

    private static string PercentDecode(string value)
    {
        var source = StrictUtf8.GetBytes(value);
        var decoded = new List<byte>(source.Length);
        for (var i = 0; i < source.Length; i++)
        {
            if (source[i] != (byte)'%') { decoded.Add(source[i]); continue; }
            if (i + 2 >= source.Length || !TryHex(source[i + 1], out var high) || !TryHex(source[i + 2], out var low))
                throw new ValidationException("检测路径百分号编码无效");
            decoded.Add((byte)(high * 16 + low));
            i += 2;
        }
        return StrictUtf8.GetString(decoded.ToArray());
    }

    private static bool TryHex(byte value, out int digit)
    {
        digit = value switch
        {
            >= (byte)'0' and <= (byte)'9' => value - '0',
            >= (byte)'a' and <= (byte)'f' => value - 'a' + 10,
            >= (byte)'A' and <= (byte)'F' => value - 'A' + 10,
            _ => -1
        };
        return digit >= 0;
    }

    private static bool IsAlphanumeric(char c) => c is >= 'a' and <= 'z' or >= '0' and <= '9';
    private static bool IsControl(Rune value) => Rune.GetUnicodeCategory(value) is UnicodeCategory.Control or UnicodeCategory.Format;

    // Mirrors the existing Swift A-label decoder. It validates punycode already
    // supplied by the user; it intentionally does not perform Unicode/IDNA conversion.
    private static void ValidatePunycode(string payload)
    {
        static ValidationException Invalid() => new("punycode 标签无效");
        if (payload.Length == 0) throw Invalid();
        try
        {
            var output = new List<uint>();
            var delimiter = payload.LastIndexOf('-');
            if (delimiter >= 0) output.AddRange(payload[..delimiter].Select(c => (uint)c));
            var rest = delimiter >= 0 ? payload[(delimiter + 1)..] : payload;
            ulong n = 128, index = 0, bias = 72;
            var cursor = 0;
            var nonAscii = false;
            while (cursor < rest.Length)
            {
                var old = index;
                ulong weight = 1, k = 36;
                while (true)
                {
                    if (cursor >= rest.Length) throw Invalid();
                    var c = rest[cursor++];
                    ulong digit = c is >= 'a' and <= 'z' ? (ulong)(c - 'a')
                        : c is >= '0' and <= '9' ? (ulong)(c - '0' + 26) : throw Invalid();
                    index = checked(index + digit * weight);
                    var threshold = k <= bias ? 1UL : k >= bias + 26 ? 26UL : k - bias;
                    if (digit < threshold) break;
                    if (k >= 1000) throw Invalid();
                    weight = checked(weight * (36 - threshold));
                    k += 36;
                }
                var count = (ulong)output.Count + 1;
                bias = Adapt(index - old, count, old == 0);
                if (index / count > 0x10ffff - n) throw Invalid();
                n += index / count;
                index %= count;
                if (n < 128 || !Rune.TryCreate((int)n, out var scalar) || IsControl(scalar) || Rune.IsWhiteSpace(scalar)
                    || n is 0x200b or 0x200c or 0x200d or 0x202e or 0xfeff)
                    throw Invalid();
                output.Insert((int)index, (uint)n);
                nonAscii = true;
                index++;
                if (output.Count > 63) throw Invalid();
            }
            if (!nonAscii) throw Invalid();
        }
        catch (OverflowException) { throw Invalid(); }
    }

    private static ulong Adapt(ulong value, ulong count, bool first)
    {
        var delta = first ? value / 700 : value / 2;
        delta = checked(delta + delta / count);
        ulong k = 0;
        while (delta > 455) { delta /= 35; k += 36; }
        return checked(k + 36 * delta / (delta + 38));
    }
}

public static class IpValidator
{
    public static int Family(string input) => input.Contains(':') ? 6 : 4;

    public static string Normalize(string input)
    {
        if (string.IsNullOrEmpty(input) || input.Length > 45 || input.Any(c => c <= 32 || c >= 127) || input.Contains('%'))
            throw new ValidationException("IP 包含非法字符");

        if (!input.Contains(':'))
        {
            // IPAddress.TryParse accepts shortened, integer and octal IPv4 forms;
            // enforce inet_pton's four canonical decimal octets before using it.
            var parts = input.Split('.');
            if (parts.Length != 4) throw new ValidationException("IPv4 / IPv6 格式无效");
            var bytes = new byte[4];
            for (var i = 0; i < 4; i++)
            {
                var part = parts[i];
                if (part.Length is < 1 or > 3 || part.Length > 1 && part[0] == '0'
                    || !part.All(c => c is >= '0' and <= '9')
                    || !byte.TryParse(part, NumberStyles.None, CultureInfo.InvariantCulture, out bytes[i]))
                    throw new ValidationException("IPv4 不接受前导零或非规范数字形式");
            }
            if (!IsPublicV4(bytes)) throw new ValidationException("默认仅接受公网 IP：已排除私网、保留、文档、回环等地址");
            return string.Join(".", bytes);
        }

        if (!input.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f' or >= 'A' and <= 'F' or ':' or '.')
            || !IPAddress.TryParse(input, out var address) || address.AddressFamily != AddressFamily.InterNetworkV6)
            throw new ValidationException("IPv4 / IPv6 格式无效");
        var b = address.GetAddressBytes();
        if ((b[0] & 0xe0) != 0x20
            || b[0] == 0x20 && b[1] == 0x01 && (b[2] == 0x0d && b[3] == 0xb8 || b[2] < 2)
            || b[0] == 0x20 && b[1] == 0x02 || b[0] == 0x3f && b[1] == 0xff && b[2] < 0x10)
            throw new ValidationException("IPv6 不是受支持的公网单播地址");
        // .NET and inet_ntop use the same longest-first RFC 5952 zero compression
        // for the accepted (non-IPv4-mapped) public unicast address ranges.
        return address.ToString().ToLowerInvariant();
    }

    private static bool IsPublicV4(byte[] b)
    {
        var a = b[0]; var c = b[1]; var d = b[2];
        if (a is 0 or 10 or 127 || a >= 224) return false;
        if (a == 100 && c is >= 64 and <= 127 || a == 169 && c == 254
            || a == 172 && c is >= 16 and <= 31 || a == 192 && c == 168) return false;
        if (a == 192 && c == 0 && d is 0 or 2 || a == 192 && c == 88 && d == 99
            || a == 198 && c is 18 or 19 || a == 198 && c == 51 && d == 100
            || a == 203 && c == 0 && d == 113) return false;
        return true;
    }

    public static List<string> ParseBatch(string input)
    {
        if (input is null || Encoding.UTF8.GetByteCount(input) > 8192) throw new ValidationException("IP 输入过长");
        var parts = input.Split([',', ';', '\n', '\r', '\t', ' '], StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length is < 1 or > 128) throw new ValidationException("请粘贴小规模 IP 列表（至多 64 个候选）");
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var result = new List<string>();
        foreach (var part in parts)
        {
            var ip = Normalize(part);
            if (seen.Add(ip)) result.Add(ip);
        }
        if (result.Count > ProbeLimits.MaxCandidates) throw new ValidationException("候选列表上限为 64");
        return result;
    }
}
