using System.Diagnostics;
using System.Net;
using EdgeSwitch.Core;

namespace EdgeSwitch.Network;

/// <summary>Three sequential strict trials per IP. Candidate concurrency (<= 4) belongs to the caller.</summary>
public sealed class ProbeService : IProbeService
{
    private readonly IConnectionFactory connections;
    private readonly IHttpResponseReader reader;
    private readonly Func<DateTimeOffset> now;
    private readonly Func<string> websocketKey;

    public ProbeService() : this(new SocketConnectionFactory()) { }
    public ProbeService(IConnectionFactory connections, IHttpResponseReader? reader = null,
        Func<DateTimeOffset>? now = null, Func<string>? websocketKey = null)
    {
        this.connections = connections ?? throw new ArgumentNullException(nameof(connections));
        this.reader = reader ?? new HttpResponseReader();
        this.now = now ?? (() => DateTimeOffset.UtcNow);
        this.websocketKey = websocketKey ?? WebSocketHandshake.FreshKey;
    }

    public async Task<ProbeSummary> ProbeAsync(string hostname, string ip, ProbeSettings settings,
        Guid networkId, CancellationToken cancellationToken)
    {
        hostname = DomainValidator.Hostname(hostname);
        ip = IpValidator.Normalize(ip);
        settings = settings.Validate(); // independent copy: caller changes cannot alter an in-flight request
        cancellationToken.ThrowIfCancellationRequested();
        var attempts = new List<ProbeAttempt>(ProbeLimits.Trials);
        for (var trial = 0; trial < ProbeLimits.Trials; trial++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            attempts.Add(await TrialAsync(hostname, ip, settings, cancellationToken).ConfigureAwait(false));
        }
        cancellationToken.ThrowIfCancellationRequested();
        return new ProbeSummary(attempts, networkId);
    }

    private async Task<ProbeAttempt> TrialAsync(string hostname, string ip, ProbeSettings settings, CancellationToken cancellationToken)
    {
        var isWebSocket = settings.Mode == ProbeMode.Websocket;
        var secure = settings.Scheme == ProbeScheme.Https;
        var key = isWebSocket ? websocketKey() : null;
        var request = HttpRequestWriter.Create(hostname, settings, key);
        var attempt = new ProbeAttempt
        {
            Date = now(),
            Tls = secure ? LayerState.Unavailable : LayerState.NotApplicable,
            WebSocket = isWebSocket ? LayerState.Unavailable : null
        };
        using var total = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        total.CancelAfter(ProbeLimits.RequestTimeout);
        var timer = Stopwatch.StartNew();
        var stage = "TCP";
        try
        {
            using var connect = CancellationTokenSource.CreateLinkedTokenSource(total.Token);
            connect.CancelAfter(ProbeLimits.ConnectTimeout);
            attempt.Tcp = LayerState.Failed;
            await using var connection = await connections.ConnectAsync(IPAddress.Parse(ip), settings.Port, connect.Token).ConfigureAwait(false);
            connect.Token.ThrowIfCancellationRequested();
            attempt.Tcp = LayerState.Passed;
            attempt.TcpMilliseconds = timer.Elapsed.TotalMilliseconds;
            attempt.ConnectedIp = connection.RemoteAddress.ToString().ToLowerInvariant();
            FixedHttpFetcher.VerifyPeer(connection, ip);
            attempt.ConnectedIp = ip;
            if (secure)
            {
                stage = "TLS";
                attempt.Tls = LayerState.Failed;
                var tlsStart = timer.Elapsed;
                await connection.AuthenticateTlsAsync(hostname, connect.Token).ConfigureAwait(false);
                connect.Token.ThrowIfCancellationRequested();
                attempt.TlsMilliseconds = (timer.Elapsed - tlsStart).TotalMilliseconds;
                attempt.Tls = LayerState.Passed;
            }
            stage = "HTTP";
            attempt.Http = LayerState.Failed;
            await connection.Stream.WriteAsync(request, total.Token).ConfigureAwait(false);
            var response = await reader.ReadAsync(connection.Stream, !isWebSocket,
                () => attempt.FirstByteMilliseconds ??= timer.Elapsed.TotalMilliseconds, total.Token).ConfigureAwait(false);
            total.Token.ThrowIfCancellationRequested();
            FixedHttpFetcher.VerifyPeer(connection, ip);
            attempt.Http = LayerState.Passed;
            attempt.StatusCode = response.Head.StatusCode;
            attempt.BodyTruncated = response.BodyTruncated;
            if (response.Head.Single("location") is { } location)
            {
                var baseUrl = new Uri(settings.Url(hostname));
                if (Uri.TryCreate(baseUrl, location, out var redirect) && redirect.Scheme is "http" or "https" or "ws" or "wss")
                    attempt.RedirectHost = redirect.IdnHost.ToLowerInvariant();
            }
            attempt.Health = Classify(response.Head.StatusCode, settings.ExpectedStatusCodes);
            if (isWebSocket)
            {
                attempt.WebSocket = LayerState.Failed;
                if (WebSocketHandshake.IsValid(response.Head, key!))
                {
                    attempt.WebSocket = LayerState.Passed;
                    attempt.Health = ServiceHealth.Healthy;
                }
                else
                {
                    if (attempt.Health == ServiceHealth.Healthy) attempt.Health = ServiceHealth.UnexpectedStatus;
                    attempt.Error = "未通过 WebSocket 101 / Upgrade / Connection / challenge 校验，或返回了未请求的协议/扩展";
                }
            }
            else if (attempt.Health != ServiceHealth.Healthy)
                attempt.Error = $"HTTP {response.Head.StatusCode} 未满足严格健康条件";
            cancellationToken.ThrowIfCancellationRequested();
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch (Exception ex) when (DiscoveryService.IsNetworkFailure(ex))
        {
            cancellationToken.ThrowIfCancellationRequested();
            attempt.Health = ServiceHealth.Unreachable;
            attempt.Error = $"{stage} 阶段：{NetworkErrors.Describe(ex)}";
            if (stage == "TLS") attempt.Tls = LayerState.Failed;
            if (stage == "HTTP" && isWebSocket) attempt.WebSocket = LayerState.Failed;
        }
        return attempt;
    }

    private static ServiceHealth Classify(int status, IReadOnlyCollection<int> expected) => status switch
    {
        >= 300 and <= 399 => ServiceHealth.Redirect,
        403 or 404 => ServiceHealth.Denied,
        429 => ServiceHealth.RateLimited,
        >= 521 and <= 526 => ServiceHealth.OriginError,
        >= 200 and <= 599 => expected.Contains(status) ? ServiceHealth.Healthy : ServiceHealth.UnexpectedStatus,
        _ => ServiceHealth.UnexpectedStatus
    };
}
