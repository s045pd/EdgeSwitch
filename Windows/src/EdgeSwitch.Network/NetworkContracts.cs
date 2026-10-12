using System.Net;
using EdgeSwitch.Core;

namespace EdgeSwitch.Network;

public enum DnsResolver { Google, Cloudflare }

public interface IDnsFamilyQuery
{
    Task<IReadOnlyList<Candidate>> QueryAsync(string hostname, string recordType, DnsResolver resolver,
        DateTimeOffset queriedAt, CancellationToken cancellationToken);
}

public interface ICloudflareDirectorySource
{
    Task<CloudflareDirectory> GetAsync(DnsSelection selection, CancellationToken cancellationToken);
}

/// <summary>The services, not a server response, choose the fixed endpoint and IP.</summary>
public sealed record FixedHttpsRequest(string Hostname, string Ip, string Path, string Accept);

public interface IFixedHttpFetcher
{
    /// <summary>Return a complete <= 64 KiB HTTP 200 body after fixed-peer and strict TLS validation.</summary>
    Task<byte[]> FetchAsync(FixedHttpsRequest request, CancellationToken cancellationToken);
}

/// <summary>Injection boundary for fake sockets. The default never resolves a hostname or uses a proxy.</summary>
public interface IConnectionFactory
{
    Task<INetworkConnection> ConnectAsync(IPAddress address, int port, CancellationToken cancellationToken);
}

public interface INetworkConnection : IAsyncDisposable
{
    IPAddress RemoteAddress { get; }
    Stream Stream { get; }
    /// <summary>On success Stream is TLS, validated by system trust and the supplied hostname.</summary>
    Task AuthenticateTlsAsync(string hostname, CancellationToken cancellationToken);
}

public interface IHttpResponseReader
{
    Task<HttpReadResult> ReadAsync(Stream stream, bool readBody, Action onFirstByte,
        CancellationToken cancellationToken);
}

public sealed record HttpReadResult(HttpResponseHead Head, byte[] Body, bool BodyTruncated);

public sealed class NetworkProtocolException(string message) : IOException(message) { }

public sealed class DnsCapacityException : EdgeSwitchException
{
    public DnsCapacityException() : base(ErrorKind.Unavailable,
        "公开 DNS 返回的候选超过 64 个或完整回答超过 128 条；没有裁剪或开始批量检测") { }
}

internal static class NetworkErrors
{
    // Response bodies, queried URLs, certificates and raw exception text are never
    // copied to diagnostics. These are small, stable, user-facing categories.
    public static string Describe(Exception error) => error switch
    {
        OperationCanceledException or TimeoutException => "请求超时",
        System.Security.Authentication.AuthenticationException => "TLS 证书或域名验证失败",
        System.Net.Sockets.SocketException => "固定地址 TCP 连接失败",
        DnsCapacityException => "公开 DNS 候选超过容量上限",
        NetworkProtocolException => "响应格式、状态或大小不符合要求",
        IOException => "网络请求未完整完成",
        _ => "网络信息不可用"
    };
}
