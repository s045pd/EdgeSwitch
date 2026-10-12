using System.Buffers.Binary;
using System.IO.Pipes;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using EdgeSwitch.Core;

namespace EdgeSwitch.Platform;

public sealed record PipeHello
{
    [JsonRequired] public int Version { get; set; } = 1;
    [JsonRequired] public string Nonce { get; set; } = "";
}
public sealed record PipeReply
{
    [JsonRequired] public int Version { get; set; } = 1;
    [JsonRequired] public Guid RequestId { get; set; }
    [JsonRequired] public WriterResult Result { get; set; } = new();
}

public static partial class PipeProtocol
{
    public const int MaximumFrame = RequestValidator.MaximumReplyBytes;
    public const int MaximumHelloFrame = 256;
    private static readonly JsonSerializerOptions WireOptions = new(EdgeJson.Options) { UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, AllowDuplicateProperties = false, MaxDepth = 20 };
    [GeneratedRegex("\\AEdgeSwitch\\.Write\\.[a-f0-9]{32}\\z", RegexOptions.CultureInvariant)] private static partial Regex PipeRegex();
    [GeneratedRegex("\\A[a-f0-9]{64}\\z", RegexOptions.CultureInvariant)] private static partial Regex NonceRegex();
    public static bool ValidPipeName(string? name) => name is not null && PipeRegex().IsMatch(name);
    public static bool ValidNonce(string? nonce) => nonce is not null && NonceRegex().IsMatch(nonce);
    private static int Limit<T>() => typeof(T) == typeof(PipeHello) ? MaximumHelloFrame : typeof(T) == typeof(ChangeRequest) ? RequestValidator.MaximumRequestBytes : MaximumFrame;

    public static void ValidateHello(PipeHello hello, string nonce)
    {
        if (hello is null || hello.Version != 1 || !ValidNonce(hello.Nonce) || !ValidNonce(nonce) ||
            !CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(hello.Nonce), Encoding.ASCII.GetBytes(nonce)))
            throw new UnauthorizedAccessException("通信会话校验失败");
    }

    internal static WriterResult ValidateReply(PipeReply reply, ChangeRequest request)
    {
        if (reply is null || reply.Version != 1 || reply.RequestId != request.Id || reply.Result is not { } response || !Enum.IsDefined(response.Status) || response.Error?.Length > 1000)
            throw new IOException("系统回执不属于本次请求或 schema 不合法");
        if (response.Status == WriterStatus.Committed)
        {
            var receipt = response.Receipt;
            if (receipt is null || receipt.Id != request.Id || !receipt.ReadbackVerified || !JournalValidation.ValidState(receipt.State) || receipt.Warning?.Length > 1000 ||
                HostsDocument.MappingText(receipt.State.Mappings) != HostsDocument.MappingText(request.Mappings))
                throw new IOException("缺少本次请求的完整核验回执");
        }
        else if (response.Receipt is not null) throw new IOException("非提交结果包含冲突的回执");
        return response;
    }

    public static async Task WriteAsync<T>(Stream pipe, T value, CancellationToken token, Action? sendStarting = null)
    {
        var body = JsonSerializer.SerializeToUtf8Bytes(value, WireOptions);
        if (body.Length <= 0 || body.Length > Limit<T>()) throw new IOException("IPC 帧超过上限");
        var header = new byte[4]; BinaryPrimitives.WriteInt32LittleEndian(header, body.Length);
        token.ThrowIfCancellationRequested();
        sendStarting?.Invoke(); // After validation/serialization, immediately before the first possible byte.
        await pipe.WriteAsync(header, token); await pipe.WriteAsync(body, token); await pipe.FlushAsync(token);
    }
    public static async Task<T> ReadAsync<T>(Stream pipe, CancellationToken token)
    {
        var header = new byte[4]; await pipe.ReadExactlyAsync(header, token);
        var count = BinaryPrimitives.ReadInt32LittleEndian(header);
        if (count <= 0 || count > Limit<T>()) throw new IOException("IPC 帧长度不合法");
        var body = new byte[count]; await pipe.ReadExactlyAsync(body, token);
        return JsonSerializer.Deserialize<T>(body, WireOptions) ?? throw new IOException("空 IPC 数据");
    }

    internal static NamedPipeServerStream CreateServer(string name)
    {
        if (!ValidPipeName(name)) throw new ArgumentException("管道名称不合法");
        using var identity = WindowsIdentity.GetCurrent();
        var sid = identity.User?.Value ?? throw new UnauthorizedAccessException("无法取得当前用户 SID");
        using var descriptor = new SecurityDescriptor($"O:{sid}D:P(A;;GA;;;{sid})(A;;GRGW;;;BA)(A;;GA;;;SY)");
        var attributes = descriptor.Attributes;
        // First instance, overlapped byte stream, local clients only. Not CurrentUserOnly:
        // another administrator may legitimately approve the initiating user's UAC request.
        var handle = NativeMethods.CreateNamedPipe(@"\\.\pipe\" + name, 3 | 0x40000000 | 0x00080000, 8, 1, 4096, 4096, 0, ref attributes);
        if (handle.IsInvalid) { handle.Dispose(); throw NativeMethods.Error("无法建立安全通信管道"); }
        return new NamedPipeServerStream(PipeDirection.InOut, true, false, handle);
    }
}
