using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using EdgeSwitch.Core;

namespace EdgeSwitch.Network;

/// <summary>Fresh, inspectable TLS options shared by all fixed-IP HTTPS connections.</summary>
public static class TlsPolicy
{
    public static SslClientAuthenticationOptions CreateClientOptions(string hostname)
    {
        var chain = new X509ChainPolicy
        {
            TrustMode = X509ChainTrustMode.System,
            VerificationFlags = X509VerificationFlags.NoFlag,
            // Prevent native AIA/root retrieval from opening an unpinned connection
            // outside the socket deadline. Windows .NET maps this to both
            // CERT_CHAIN_DISABLE_AIA and CERT_CHAIN_DISABLE_AUTH_ROOT_AUTO_UPDATE.
            DisableCertificateDownloads = true,
            // Deliberate availability/security tradeoff: no live CRL/OCSP lookups,
            // and no claim that revocation status was checked. System chain/name,
            // validity and server-auth purpose checks remain mandatory.
            RevocationMode = X509RevocationMode.NoCheck
        };
        chain.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1")); // TLS Web Server Authentication
        return new SslClientAuthenticationOptions
        {
            TargetHost = DomainValidator.Hostname(hostname),
            CertificateChainPolicy = chain,
            EnabledSslProtocols = SslProtocols.None,
            AllowRenegotiation = false,
            ApplicationProtocols = [SslApplicationProtocol.Http11]
        };
    }
}

/// <summary>Direct IP Socket transport: no DNS APIs, HttpClient, proxy or redirect implementation.</summary>
public sealed class SocketConnectionFactory : IConnectionFactory
{
    public async Task<INetworkConnection> ConnectAsync(IPAddress address, int port, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(address);
        _ = IpValidator.Normalize(address.ToString());
        if (port is < 1 or > 65535) throw new ValidationException("连接端口无效");
        cancellationToken.ThrowIfCancellationRequested();
        var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        try
        {
            await socket.ConnectAsync(new IPEndPoint(address, port), cancellationToken).ConfigureAwait(false);
            cancellationToken.ThrowIfCancellationRequested();
            if (socket.RemoteEndPoint is not IPEndPoint remote || !remote.Address.Equals(address) || remote.Port != port)
                throw new NetworkProtocolException("实际远端与指定固定地址不符");
            return new SocketConnection(socket, remote.Address);
        }
        catch { socket.Dispose(); throw; }
    }

    private sealed class SocketConnection : INetworkConnection
    {
        private readonly Socket socket;
        private Stream stream;
        private bool authenticated;
        public IPAddress RemoteAddress { get; }
        public Stream Stream => stream;

        public SocketConnection(Socket socket, IPAddress remote)
        {
            this.socket = socket;
            RemoteAddress = remote;
            stream = new NetworkStream(socket, ownsSocket: true);
        }

        public async Task AuthenticateTlsAsync(string hostname, CancellationToken cancellationToken)
        {
            hostname = DomainValidator.Hostname(hostname);
            if (authenticated || stream is SslStream) throw new InvalidOperationException("TLS has already been requested.");
            cancellationToken.ThrowIfCancellationRequested();
            // No validation callbacks, custom trust store or client certificates.
            // SslStream still validates the system trust chain AND TargetHost/SNI,
            // but the chain policy cannot initiate certificate downloads.
            var tls = new SslStream(stream, leaveInnerStreamOpen: false);
            stream = tls; // even a failed handshake remains owned and will be disposed
            await tls.AuthenticateAsClientAsync(TlsPolicy.CreateClientOptions(hostname), cancellationToken).ConfigureAwait(false);
            cancellationToken.ThrowIfCancellationRequested();
            if (!tls.IsAuthenticated || !tls.IsEncrypted
                || !tls.NegotiatedApplicationProtocol.Equals(default(SslApplicationProtocol))
                    && !tls.NegotiatedApplicationProtocol.Equals(SslApplicationProtocol.Http11))
                throw new AuthenticationException("TLS/HTTP 1.1 authentication incomplete.");
            authenticated = true;
        }

        public ValueTask DisposeAsync()
        {
            // Abort the owned socket before disposing TLS, so disposal cannot extend
            // the bounded request with a close-notify exchange or a pending read.
            socket.Dispose();
            stream.Dispose();
            return ValueTask.CompletedTask;
        }
    }
}

/// <summary>Strict fixed-IP HTTPS GET for the known DoH/catalog services.</summary>
public sealed class FixedHttpFetcher : IFixedHttpFetcher
{
    private readonly IConnectionFactory connections;
    private readonly IHttpResponseReader reader;
    public FixedHttpFetcher() : this(new SocketConnectionFactory()) { }
    public FixedHttpFetcher(IConnectionFactory connections, IHttpResponseReader? reader = null)
    {
        this.connections = connections ?? throw new ArgumentNullException(nameof(connections));
        this.reader = reader ?? new HttpResponseReader();
    }

    public async Task<byte[]> FetchAsync(FixedHttpsRequest request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        var hostname = DomainValidator.Hostname(request.Hostname);
        var ip = IpValidator.Normalize(request.Ip);
        var wire = HttpRequestWriter.Create(hostname, new ProbeSettings { Path = request.Path }, accept: request.Accept);
        cancellationToken.ThrowIfCancellationRequested();
        using var total = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        total.CancelAfter(ProbeLimits.RequestTimeout);
        try
        {
            using var connect = CancellationTokenSource.CreateLinkedTokenSource(total.Token);
            connect.CancelAfter(ProbeLimits.ConnectTimeout);
            await using var connection = await connections.ConnectAsync(IPAddress.Parse(ip), 443, connect.Token).ConfigureAwait(false);
            connect.Token.ThrowIfCancellationRequested();
            VerifyPeer(connection, ip);
            await connection.AuthenticateTlsAsync(hostname, connect.Token).ConfigureAwait(false);
            connect.Token.ThrowIfCancellationRequested();
            // Connect deadline covers TCP + TLS; it is not reused for HTTP I/O.
            await connection.Stream.WriteAsync(wire, total.Token).ConfigureAwait(false);
            var response = await reader.ReadAsync(connection.Stream, true, () => { }, total.Token).ConfigureAwait(false);
            total.Token.ThrowIfCancellationRequested();
            VerifyPeer(connection, ip);
            if (response.Head.StatusCode != 200 || response.Head.Headers.ContainsKey("location")
                || response.BodyTruncated || response.Body.Length > ProbeLimits.MaxBodyBytes
                || response.Head.Single("content-encoding") is { } encoding && !encoding.Equals("identity", StringComparison.OrdinalIgnoreCase))
                throw new NetworkProtocolException("官方 HTTPS 状态、响应编码或完整性无效（不接受重定向）");
            cancellationToken.ThrowIfCancellationRequested();
            return response.Body;
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        { throw new TimeoutException("固定地址 HTTPS 请求超时"); }
    }

    internal static void VerifyPeer(INetworkConnection connection, string expected)
    {
        string observed;
        try { observed = IpValidator.Normalize(connection.RemoteAddress.ToString()); }
        catch (ValidationException) { throw new NetworkProtocolException("实际固定远端地址无法核验"); }
        if (!string.Equals(observed, expected, StringComparison.Ordinal))
            throw new NetworkProtocolException("实际连接地址与指定候选不符；没有把结果归给该候选");
    }
}
