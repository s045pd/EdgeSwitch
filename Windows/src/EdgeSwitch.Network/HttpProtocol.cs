using System.Collections.ObjectModel;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using EdgeSwitch.Core;

namespace EdgeSwitch.Network;

public sealed class HttpResponseHead
{
    public string Version { get; }
    public int StatusCode { get; }
    public IReadOnlyDictionary<string, IReadOnlyList<string>> Headers { get; }
    internal HttpResponseHead(string version, int statusCode, Dictionary<string, List<string>> fields)
    {
        Version = version;
        StatusCode = statusCode;
        Headers = new ReadOnlyDictionary<string, IReadOnlyList<string>>(fields.ToDictionary(p => p.Key,
            p => (IReadOnlyList<string>)Array.AsReadOnly(p.Value.ToArray()), StringComparer.OrdinalIgnoreCase));
    }
    public string? Single(string name)
    {
        if (!Headers.TryGetValue(name, out var values)) return null;
        if (values.Count != 1) throw new NetworkProtocolException("HTTP 单值头重复");
        return values[0];
    }
}

/// <summary>HTTP/1.x framing with bounded headers, chunk overhead and retained body.</summary>
public sealed class HttpResponseReader : IHttpResponseReader
{
    public const int MaximumHeaderBytes = 32_768;
    public const int MaximumFields = 128;
    private static readonly HashSet<string> SingletonFields = new(StringComparer.OrdinalIgnoreCase)
    { "content-length", "transfer-encoding", "content-encoding", "location", "upgrade", "sec-websocket-accept", "sec-websocket-protocol", "sec-websocket-extensions" };

    public static HttpResponseHead ParseHeader(byte[] bytes)
    {
        if (bytes is null || bytes.Length is < 4 or > MaximumHeaderBytes
            || !bytes.AsSpan(bytes.Length - 4).SequenceEqual("\r\n\r\n"u8))
            throw new NetworkProtocolException("HTTP 响应头不完整或超出上限");
        // HTAB is permitted only as field OWS; all other control bytes are rejected.
        if (bytes.Any(b => b < 32 && b is not (9 or 10 or 13) || b is >= 127 and <= 159))
            throw new NetworkProtocolException("HTTP 响应头包含控制字节");
        var text = Encoding.Latin1.GetString(bytes, 0, bytes.Length - 4);
        var lines = text.Split("\r\n", StringSplitOptions.None);
        if (lines.Length == 0 || lines.Length - 1 > MaximumFields) throw new NetworkProtocolException("HTTP 响应头数量无效");
        var start = lines[0];
        if (start.Length < 12 || start[..8] is not ("HTTP/1.1" or "HTTP/1.0") || start[8] != ' '
            || !start.AsSpan(9, 3).ToArray().All(c => c is >= '0' and <= '9')
            || start.Length > 12 && start[12] != ' ' || start.Any(c => c < 32 || c is >= (char)127 and <= (char)159)
            || !int.TryParse(start.AsSpan(9, 3), NumberStyles.None, CultureInfo.InvariantCulture, out var status)
            || status is < 100 or > 599)
            throw new NetworkProtocolException("HTTP 状态行无效");
        var fields = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        foreach (var line in lines.Skip(1))
        {
            var (name, value) = ParseField(line);
            if (fields.TryGetValue(name, out var values))
            {
                if (SingletonFields.Contains(name)) throw new NetworkProtocolException("HTTP 关键头重复");
                values.Add(value);
            }
            else fields.Add(name, [value]);
        }
        var head = new HttpResponseHead(start[..8], status, fields);
        ValidateFraming(head);
        return head;
    }

    private static (string Name, string Value) ParseField(string line)
    {
        var colon = line.IndexOf(':');
        if (colon <= 0 || !line[..colon].All(IsToken) || line.Any(c => c is '\r' or '\n'
            || c < 32 && c != '\t' || c is >= (char)127 and <= (char)159))
            throw new NetworkProtocolException("HTTP 字段格式无效（不接受折行）");
        return (line[..colon].ToLowerInvariant(), line[(colon + 1)..].Trim(' ', '\t'));
    }

    private static void ValidateFraming(HttpResponseHead head)
    {
        var length = head.Single("content-length");
        var transfer = head.Single("transfer-encoding");
        if (length is not null && (length.Length == 0 || !length.All(c => c is >= '0' and <= '9')
            || !long.TryParse(length, NumberStyles.None, CultureInfo.InvariantCulture, out _)))
            throw new NetworkProtocolException("HTTP Content-Length 无效");
        if (transfer is not null && (length is not null || !transfer.Equals("chunked", StringComparison.OrdinalIgnoreCase)
            || head.Version != "HTTP/1.1"))
            throw new NetworkProtocolException("HTTP 传输编码不支持或消息边界有歧义");
    }

    internal static bool IsToken(char c) => c is >= '0' and <= '9' or >= 'a' and <= 'z' or >= 'A' and <= 'Z'
        || "!#$%&'*+-.^_`|~".Contains(c);

    public async Task<HttpReadResult> ReadAsync(Stream stream, bool readBody, Action onFirstByte,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(stream);
        ArgumentNullException.ThrowIfNull(onFirstByte);
        var reader = new WireReader(stream, onFirstByte);
        var totalHeaderBytes = 0;
        var totalFields = 0;
        HttpResponseHead? head = null;
        for (var block = 0; block < 8; block++)
        {
            using var header = new MemoryStream();
            var tail = 0U;
            while (true)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (++totalHeaderBytes > MaximumHeaderBytes) throw new NetworkProtocolException("HTTP 响应头超出 32 KiB");
                var b = await reader.ByteAsync(cancellationToken).ConfigureAwait(false);
                if (b < 0) throw new NetworkProtocolException("HTTP 响应头未完整结束");
                header.WriteByte((byte)b);
                tail = (tail << 8) | (byte)b;
                if (header.Length >= 4 && tail == 0x0d0a0d0a) break;
            }
            head = ParseHeader(header.ToArray());
            totalFields += head.Headers.Sum(p => p.Value.Count);
            if (totalFields > MaximumFields) throw new NetworkProtocolException("HTTP 响应字段超过上限");
            if (head.StatusCode is >= 200 or 101) break;
            head = null;
        }
        if (head is null) throw new NetworkProtocolException("HTTP 临时响应数量超过上限");
        cancellationToken.ThrowIfCancellationRequested();
        // A WebSocket probe finishes at the opening handshake; never consume frames.
        if (!readBody || head.StatusCode is 101 or 204 or 304)
            return new HttpReadResult(head, [], false);
        using var body = new MemoryStream();
        if (head.Single("transfer-encoding") is not null)
        {
            var chunked = await ReadChunkedAsync(reader, body, cancellationToken).ConfigureAwait(false);
            return new HttpReadResult(head, chunked.Body, chunked.Truncated);
        }
        var lengthText = head.Single("content-length");
        if (lengthText is not null)
        {
            var length = long.Parse(lengthText, CultureInfo.InvariantCulture);
            await CopyExactAsync(reader, body, (int)Math.Min(length, ProbeLimits.MaxBodyBytes), cancellationToken).ConfigureAwait(false);
            return new HttpReadResult(head, body.ToArray(), length > ProbeLimits.MaxBodyBytes);
        }
        var buffer = new byte[4096];
        while (body.Length < ProbeLimits.MaxBodyBytes)
        {
            var read = await reader.ReadAsync(buffer.AsMemory(0, Math.Min(buffer.Length, ProbeLimits.MaxBodyBytes - (int)body.Length)), cancellationToken).ConfigureAwait(false);
            if (read == 0) return new HttpReadResult(head, body.ToArray(), false);
            body.Write(buffer, 0, read);
        }
        // For EOF-delimited bodies stop at the cap; do not wait or read beyond it just
        // to distinguish exactly-cap bytes from an oversized response.
        return new HttpReadResult(head, body.ToArray(), true);
    }

    private static async Task<(byte[] Body, bool Truncated)> ReadChunkedAsync(WireReader reader, MemoryStream body, CancellationToken token)
    {
        var overhead = 0;
        for (var chunks = 0; chunks < 1024; chunks++)
        {
            var line = await ReadLineAsync(reader, token).ConfigureAwait(false);
            overhead += line.Length + 2;
            if (overhead > MaximumHeaderBytes) throw new NetworkProtocolException("HTTP 分块编码开销超出上限");
            var semicolon = line.IndexOf(';');
            var sizeText = semicolon < 0 ? line : line[..semicolon];
            if (sizeText.Length is < 1 or > 16 || !sizeText.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f' or >= 'A' and <= 'F')
                || !ulong.TryParse(sizeText, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var size)
                || semicolon >= 0 && !ValidChunkExtensions(line[semicolon..]))
                throw new NetworkProtocolException("HTTP 分块长度无效");
            if (size == 0)
            {
                for (var fields = 0; fields <= MaximumFields; fields++)
                {
                    var trailer = await ReadLineAsync(reader, token).ConfigureAwait(false);
                    overhead += trailer.Length + 2;
                    if (overhead > MaximumHeaderBytes) throw new NetworkProtocolException("HTTP 尾部超出上限");
                    if (trailer.Length == 0) return (body.ToArray(), false);
                    if (fields == MaximumFields) throw new NetworkProtocolException("HTTP 尾部字段超出上限");
                    var (name, _) = ParseField(trailer);
                    if (SingletonFields.Contains(name) || name is "connection" or "host")
                        throw new NetworkProtocolException("HTTP 尾部不能改变消息或握手语义");
                }
            }
            var remaining = ProbeLimits.MaxBodyBytes - (int)body.Length;
            await CopyExactAsync(reader, body, (int)Math.Min(size, (ulong)remaining), token).ConfigureAwait(false);
            if (size > (ulong)remaining) return (body.ToArray(), true);
            if (await reader.ByteAsync(token).ConfigureAwait(false) != '\r' || await reader.ByteAsync(token).ConfigureAwait(false) != '\n')
                throw new NetworkProtocolException("HTTP 分块分隔符无效");
            overhead += 2;
        }
        throw new NetworkProtocolException("HTTP 分块数量超出上限");
    }

    private static async Task CopyExactAsync(WireReader reader, MemoryStream output, int count, CancellationToken token)
    {
        var buffer = new byte[Math.Min(4096, Math.Max(1, count))];
        while (count > 0)
        {
            var read = await reader.ReadAsync(buffer.AsMemory(0, Math.Min(buffer.Length, count)), token).ConfigureAwait(false);
            if (read == 0) throw new NetworkProtocolException("HTTP 正文提前结束");
            output.Write(buffer, 0, read);
            count -= read;
        }
    }

    private static async Task<string> ReadLineAsync(WireReader reader, CancellationToken token)
    {
        var bytes = new List<byte>();
        while (bytes.Count <= 1024)
        {
            var b = await reader.ByteAsync(token).ConfigureAwait(false);
            if (b == '\r')
            {
                if (await reader.ByteAsync(token).ConfigureAwait(false) != '\n') break;
                return Encoding.Latin1.GetString(bytes.ToArray());
            }
            if (b < 32 && b != '\t' || b is >= 127 and <= 159) break;
            bytes.Add((byte)b);
        }
        throw new NetworkProtocolException("HTTP 分块行/尾部字段格式或长度无效");
    }

    private static bool ValidChunkExtensions(string text)
    {
        var i = 0;
        while (i < text.Length)
        {
            if (text[i++] != ';') return false;
            var start = i;
            while (i < text.Length && IsToken(text[i])) i++;
            if (i == start) return false;
            if (i == text.Length || text[i] == ';') continue;
            if (text[i++] != '=') return false;
            if (i < text.Length && text[i] == '"')
            {
                i++;
                var closed = false;
                while (i < text.Length)
                {
                    var c = text[i++];
                    if (c == '"') { closed = true; break; }
                    if (c == '\\') { if (i == text.Length) return false; c = text[i++]; }
                    if (c < 32 || c > 126) return false;
                }
                if (!closed) return false;
            }
            else
            {
                start = i;
                while (i < text.Length && IsToken(text[i])) i++;
                if (i == start) return false;
            }
        }
        return true;
    }

    private sealed class WireReader(Stream stream, Action firstByte)
    {
        private readonly byte[] buffer = new byte[4096];
        private int start, end;
        private bool observed;

        public async Task<int> ByteAsync(CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            if (start == end)
            {
                end = await stream.ReadAsync(buffer, token).ConfigureAwait(false);
                start = 0;
                if (end == 0) return -1;
                MarkFirstByte();
            }
            return buffer[start++];
        }
        public async Task<int> ReadAsync(Memory<byte> destination, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            if (start < end)
            {
                var count = Math.Min(end - start, destination.Length);
                buffer.AsMemory(start, count).CopyTo(destination);
                start += count;
                return count;
            }
            var read = await stream.ReadAsync(destination, token).ConfigureAwait(false);
            if (read > 0) MarkFirstByte();
            return read;
        }
        private void MarkFirstByte() { if (!observed) { observed = true; firstByte(); } }
    }
}

public static class HttpRequestWriter
{
    public static byte[] Create(string hostname, ProbeSettings settings, string? webSocketKey = null, string accept = "*/*")
    {
        hostname = DomainValidator.Hostname(hostname);
        settings = settings.Validate();
        if (accept is not ("*/*" or "application/json" or "application/dns-json")) throw new ValidationException("请求 Accept 无效");
        var defaultPort = settings.Scheme == ProbeScheme.Https ? 443 : 80;
        var host = settings.Port == defaultPort ? hostname : $"{hostname}:{settings.Port}";
        var target = new StringBuilder();
        foreach (var b in Encoding.UTF8.GetBytes(settings.Path))
        {
            // Preserve validated origin-form path/query bytes and existing % escapes.
            if (b is >= 33 and <= 126) target.Append((char)b);
            else target.Append('%').Append(b.ToString("X2", CultureInfo.InvariantCulture));
        }
        var request = new StringBuilder($"GET {target} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: EdgeSwitch/1.0\r\nAccept: {accept}\r\nAccept-Encoding: identity\r\n");
        if (settings.Mode == ProbeMode.Websocket)
        {
            if (webSocketKey is null) throw new ValidationException("缺少 WebSocket 随机 challenge");
            _ = WebSocketHandshake.ExpectedAccept(webSocketKey);
            request.Append("Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ")
                .Append(webSocketKey).Append("\r\nSec-WebSocket-Version: 13\r\n");
        }
        else
        {
            if (webSocketKey is not null) throw new ValidationException("HTTP 模式不能发送 WebSocket challenge");
            request.Append("Connection: close\r\n");
        }
        request.Append("\r\n");
        return Encoding.ASCII.GetBytes(request.ToString());
    }
}

public static class WebSocketHandshake
{
    public static string FreshKey() => Convert.ToBase64String(RandomNumberGenerator.GetBytes(16));
    public static string ExpectedAccept(string key)
    {
        byte[] decoded;
        try { decoded = Convert.FromBase64String(key); }
        catch (FormatException) { throw new ValidationException("WebSocket challenge 不是规范 Base64"); }
        if (decoded.Length != 16 || Convert.ToBase64String(decoded) != key)
            throw new ValidationException("WebSocket challenge 必须是 16 个随机字节");
        // SHA-1 is required by RFC 6455; it is not used for certificate or data trust.
        return Convert.ToBase64String(SHA1.HashData(Encoding.ASCII.GetBytes(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")));
    }
    public static bool IsValid(HttpResponseHead head, string key)
    {
        if (head.Version != "HTTP/1.1" || head.StatusCode != 101
            || !string.Equals(head.Single("upgrade"), "websocket", StringComparison.OrdinalIgnoreCase)
            || head.Single("sec-websocket-accept") != ExpectedAccept(key)
            || head.Headers.ContainsKey("sec-websocket-protocol") || head.Headers.ContainsKey("sec-websocket-extensions")
            || !head.Headers.TryGetValue("connection", out var connection)) return false;
        var tokens = connection.SelectMany(v => v.Split(',')).Select(v => v.Trim(' ', '\t')).ToArray();
        return tokens.All(t => t.Length > 0 && t.All(HttpResponseReader.IsToken))
            && tokens.Any(t => t.Equals("upgrade", StringComparison.OrdinalIgnoreCase));
    }
}
