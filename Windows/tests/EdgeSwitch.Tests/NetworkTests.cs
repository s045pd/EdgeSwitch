using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using EdgeSwitch.Core;
using EdgeSwitch.Network;

namespace EdgeSwitch.Tests;

// Authored before implementation. Only in-memory fake transports are used. These
// assertions have NOT been executed: the approved spec reserves tests for the user.
internal static class NetworkTests
{
    private static readonly DateTimeOffset Now = new(2026, 10, 11, 0, 0, 0, TimeSpan.Zero);
    private const string Key = "dGhlIHNhbXBsZSBub25jZQ==";

    public static void Run()
    {
        DnsParserChecksQuestionCnameTtlAndBounds();
        DiscoveryKeepsPartialSuccessAndProvenance();
        DiscoveryCapacityIsFatalAndCancellationPropagates();
        DirectoryValidationAndBoundedSampling();
        DirectoryBootstrapCacheAndTwoAttemptLimit();
        TlsPolicyKeepsSystemTrustWithoutCertificateNetworkDownloads();
        FixedFetcherRejectsUnverifiedOrIncompleteResponses();
        HttpParserRejectsAmbiguityAndBoundsBodies();
        WebSocketHandshakeIsStrict();
        ProbeUsesThreeFixedIpTrialsAndOriginalIdentity();
        ProbeFailuresNeverBecomeHealthy();
        RequestEncodingDoesNotInjectHeaders();
    }

    private static void DnsParserChecksQuestionCnameTtlAndBounds()
    {
        var body = Bytes("""
            {"Status":0,"Question":[{"name":"EXAMPLE.com.","type":1}],"Answer":[
              {"name":"example.com.","type":5,"TTL":30,"data":"edge.example.com."},
              {"name":"edge.example.com.","type":1,"TTL":120,"data":"1.1.1.1"},
              {"name":"edge.example.com.","type":1,"TTL":20,"data":"1.1.1.1"},
              {"name":"unrelated.example.com.","type":1,"TTL":2,"data":"8.8.8.8"},
              {"name":"edge.example.com.","type":1,"TTL":2,"data":"127.0.0.1"}]}
            """);
        var records = DnsQueryService.Decode(body, "example.com", "A", DnsResolver.Google, Now);
        Check.Equal(1, records.Count);
        Check.Equal("1.1.1.1", records[0].Ip);
        Check.Equal<int?>(20, records[0].Dns!.Ttl);
        Check.Equal(Now, records[0].Dns!.QueriedAt);
        Check.Equal("A", records[0].Dns!.RecordType);
        Check.Throws<IOException>(() => DnsQueryService.Decode(Bytes("{\"Status\":0,\"TC\":true}"), "example.com", "A", DnsResolver.Google, Now));
        Check.Throws<IOException>(() => DnsQueryService.Decode(Bytes("{\"Status\":3}"), "example.com", "A", DnsResolver.Google, Now));
        Check.Throws<IOException>(() => DnsQueryService.Decode(Bytes("{\"Status\":0,\"Question\":[{\"name\":\"elsewhere.com\",\"type\":1}]}"), "example.com", "A", DnsResolver.Google, Now));
        Check.Throws<IOException>(() => DnsQueryService.Decode(Bytes("{\"Status\":0,\"Status\":3}"), "example.com", "A", DnsResolver.Google, Now));
        Check.Throws<IOException>(() => DnsQueryService.Decode(new byte[65_537], "example.com", "A", DnsResolver.Google, Now));
        Check.Throws<DnsCapacityException>(() => DnsQueryService.Decode(DnsBody(129), "example.com", "A", DnsResolver.Google, Now));
        Check.Throws<DnsCapacityException>(() => DnsQueryService.Decode(DnsBody(65), "example.com", "A", DnsResolver.Google, Now));
        var v6 = DnsQueryService.Decode(Bytes("{\"Status\":0,\"Answer\":[{\"name\":\"example.com\",\"type\":28,\"TTL\":-1,\"data\":\"2606:4700:4700:0:0:0:0:1111\"}]}"), "example.com", "AAAA", DnsResolver.Cloudflare, Now);
        Check.Equal("2606:4700:4700::1111", v6.Single().Ip);
        Check.Equal<int?>(null, v6.Single().Dns!.Ttl);
    }

    private static void DiscoveryKeepsPartialSuccessAndProvenance()
    {
        var dns = new FakeDns((_, type, resolver) => type == "AAAA"
            ? throw new IOException("family unavailable")
            : [DnsCandidate("1.1.1.1", resolver == DnsResolver.Google ? 90 : 30)]);
        var directory = new FakeDirectory(() => throw new IOException("catalog unavailable"));
        var service = new DiscoveryService(dns, directory, () => Now, () => 7);
        var result = Await(service.DiscoverAsync("EXAMPLE.com.", DnsSelection.Automatic, default));
        Check.Equal(4, dns.Calls.Count);
        Check.True(dns.Calls.All(c => c.Host == "example.com"));
        Check.Equal(1, result.Candidates.Count);
        Check.Equal(2, result.Candidates[0].DnsSources!.Count);
        Check.Equal<int?>(90, result.Candidates[0].DnsSources![0].Ttl);
        Check.Equal<int?>(30, result.Candidates[0].DnsSources![1].Ttl);
        Check.Equal(3, result.Warnings.Count);
        Check.True(!result.IsCloudflare);
        var only = Await(service.DiscoverDnsOnlyAsync("example.com", DnsSelection.Google, default));
        Check.Equal(1, directory.Calls);
        Check.Equal(1, only.Candidates[0].DnsSources!.Count);
        Check.True(dns.Calls.TakeLast(2).All(c => c.Resolver == DnsResolver.Google));
        Check.Throws<EdgeSwitchException>(() => Await(new DiscoveryService(new FakeDns((_, _, _) => []), directory).DiscoverDnsOnlyAsync("example.com", DnsSelection.Google, default)));

        var fresh = CloudflareDirectory.Decode(CatalogBody(), Now);
        var cf = Await(new DiscoveryService(new FakeDns((_, type, _) => type == "A" ? [DnsCandidate("104.16.0.1", 10)] : []), new FakeDirectory(() => fresh), () => Now, () => 1).DiscoverAsync("example.com", DnsSelection.Google, default));
        Check.True(cf.IsCloudflare);
        Check.Equal(9, cf.Candidates.Count);
        Check.Equal(8, cf.Candidates.Count(c => c.Source == CandidateSource.Cdn));
        var notCf = Await(new DiscoveryService(new FakeDns((_, type, _) => type == "A" ? [DnsCandidate("8.8.8.8", 10)] : []), new FakeDirectory(() => fresh), () => Now).DiscoverAsync("example.com", DnsSelection.Google, default));
        Check.True(!notCf.IsCloudflare);
        Check.Equal(1, notCf.Candidates.Count);
        var stale = Await(new DiscoveryService(new FakeDns((_, type, _) => type == "A" ? [DnsCandidate("104.16.0.1", 10)] : []), new FakeDirectory(() => fresh), () => Now.AddDays(1)).DiscoverAsync("example.com", DnsSelection.Google, default));
        Check.True(!stale.IsCloudflare && stale.Warnings.Count == 1);
    }

    private static void DiscoveryCapacityIsFatalAndCancellationPropagates()
    {
        var catalog = new FakeDirectory(() => CloudflareDirectory.Decode(CatalogBody(), Now));
        var tooMany = new FakeDns((_, type, resolver) => type == "A"
            ? Enumerable.Range(resolver == DnsResolver.Google ? 1 : 34, 33).Select(i => DnsCandidate($"8.8.8.{i}", 1)).ToArray() : []);
        Check.Throws<DnsCapacityException>(() => Await(new DiscoveryService(tooMany, catalog, () => Now).DiscoverAsync("example.com", DnsSelection.Automatic, default)));
        Check.Equal(0, catalog.Calls);
        var excessiveAnswer = new FakeDns((_, _, resolver) => resolver == DnsResolver.Google ? throw new DnsCapacityException() : [DnsCandidate("1.1.1.1", 1)]);
        Check.Throws<DnsCapacityException>(() => Await(new DiscoveryService(excessiveAnswer, catalog).DiscoverDnsOnlyAsync("example.com", DnsSelection.Automatic, default)));
        using var cancelled = new CancellationTokenSource();
        cancelled.Cancel();
        var noCalls = new FakeDns((_, _, _) => throw new InvalidOperationException("Must not query"));
        Check.Throws<OperationCanceledException>(() => Await(new DiscoveryService(noCalls, catalog).DiscoverAsync("example.com", DnsSelection.Google, cancelled.Token)));
        Check.Equal(0, noCalls.Calls.Count);
        Check.Throws<ValidationException>(() => Await(new DiscoveryService(noCalls, catalog).DiscoverAsync("example.com", (DnsSelection)99, default)));
    }

    private static void DirectoryValidationAndBoundedSampling()
    {
        var directory = CloudflareDirectory.Decode(CatalogBody(), Now);
        Check.True(directory.IsFresh(Now.AddHours(23.9)));
        Check.True(!directory.IsFresh(Now.AddHours(24)) && !directory.IsFresh(Now.AddSeconds(-1)));
        Check.True(directory.Contains("104.16.3.4") && directory.Contains("2606:4700::1111"));
        Check.True(!directory.Contains("1.1.1.1") && !directory.Contains("127.0.0.1"));
        var sample = directory.Sample([], 64, 42);
        Check.Equal(8, sample.Count);
        Check.Equal(6, sample.Count(c => IpValidator.Family(c.Ip) == 4));
        Check.Equal(2, sample.Count(c => IpValidator.Family(c.Ip) == 6));
        Check.Equal(8, sample.Select(c => c.Ip).Distinct().Count());
        Check.True(sample.All(c => directory.Contains(c.Ip) && c.Cdn!.SourceUrl == CloudflareDirectory.Endpoint && c.Cdn.QueriedAt == Now));
        Check.Equal(string.Join(',', sample.Select(c => c.Ip)), string.Join(',', directory.Sample([], 64, 42).Select(c => c.Ip)));
        Check.Equal(2, directory.Sample([], 2, 42).Count);
        Check.Equal(0, directory.Sample([], 0, 42).Count);
        Check.True(directory.Sample(sample.Select(c => c.Ip), 64, 42).All(c => !sample.Any(s => s.Ip == c.Ip)));
        var tiny = CloudflareDirectory.Decode(CatalogBody("1.1.1.0/30"), Now).Sample([], 64, 0);
        Check.True(tiny.Where(c => IpValidator.Family(c.Ip) == 4).All(c => c.Ip is "1.1.1.1" or "1.1.1.2"));
        foreach (var cidr in new[] { "104.16.0.1/13", "104.16.0.0/013", "10.0.0.0/8", "198.0.0.0/8", "1.1.1.0/31", "0.0.0.0/0", "2001:db8::/32" })
            Check.Throws<IOException>(() => CloudflareDirectory.Decode(CatalogBody(cidr), Now));
        Check.Throws<IOException>(() => CloudflareDirectory.Decode(Bytes("{\"success\":false,\"result\":{\"ipv4_cidrs\":[],\"ipv6_cidrs\":[]}}"), Now));
        Check.Throws<IOException>(() => CloudflareDirectory.Decode(Bytes("{\"success\":true,\"result\":{\"ipv4_cidrs\":[\"104.16.0.0/13\",\"104.16.0.0/13\"],\"ipv6_cidrs\":[\"2606:4700::/32\"]}}"), Now));
    }

    private static void DirectoryBootstrapCacheAndTwoAttemptLimit()
    {
        var clock = Now;
        var dns = new FakeDns((host, type, _) => { Check.Equal("api.cloudflare.com", host); return type == "A" ? [DnsCandidate("1.1.1.1", 60), DnsCandidate("8.8.8.8", 60), DnsCandidate("9.9.9.9", 60)] : []; });
        var fetcher = new FakeFetcher(r => { Check.Equal("api.cloudflare.com", r.Hostname); Check.Equal("/client/v4/ips", r.Path); return CatalogBody(); });
        var source = new CloudflareCatalogService(dns, fetcher, new CloudflareCatalogCache(), () => clock);
        Await(source.GetAsync(DnsSelection.Google, default));
        Check.Equal(1, fetcher.Calls.Count);
        clock = Now.AddHours(23);
        Await(source.GetAsync(DnsSelection.Cloudflare, default));
        Check.Equal(1, fetcher.Calls.Count);
        clock = Now.AddHours(24);
        Await(source.GetAsync(DnsSelection.Cloudflare, default));
        Check.Equal(2, fetcher.Calls.Count);
        var badFetch = new FakeFetcher(_ => throw new IOException("not a directory"));
        Check.Throws<IOException>(() => Await(new CloudflareCatalogService(dns, badFetch, new CloudflareCatalogCache(), () => Now).GetAsync(DnsSelection.Google, default)));
        Check.Equal(2, badFetch.Calls.Count);
        Check.Equal("1.1.1.1", badFetch.Calls[0].Ip);
        Check.Equal("8.8.8.8", badFetch.Calls[1].Ip);

        var dohFetch = new FakeFetcher(_ => Bytes("{\"Status\":0}"));
        var doh = new DnsQueryService(dohFetch);
        Await(doh.QueryAsync("example.com", "A", DnsResolver.Google, Now, default));
        Await(doh.QueryAsync("example.com", "AAAA", DnsResolver.Cloudflare, Now, default));
        Check.Equal(new FixedHttpsRequest("dns.google", "8.8.8.8", "/resolve?name=example.com&type=A", "application/dns-json"), dohFetch.Calls[0]);
        Check.Equal(new FixedHttpsRequest("cloudflare-dns.com", "1.1.1.1", "/dns-query?name=example.com&type=AAAA", "application/dns-json"), dohFetch.Calls[1]);
    }

    private static void HttpParserRejectsAmbiguityAndBoundsBodies()
    {
        var reader = new HttpResponseReader();
        var firstBytes = 0;
        var response = Await(reader.ReadAsync(new MemoryStream(Bytes("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n")), true, () => firstBytes++, default));
        Check.Equal(200, response.Head.StatusCode);
        Check.Equal("abc", Encoding.ASCII.GetString(response.Body));
        Check.Equal(1, firstBytes);
        Check.True(!response.BodyTruncated);
        var oversized = Bytes("HTTP/1.1 200 OK\r\nContent-Length: 65537\r\n\r\n" + new string('x', 65_537));
        var capped = Await(reader.ReadAsync(new MemoryStream(oversized), true, () => { }, default));
        Check.Equal(65_536, capped.Body.Length);
        Check.True(capped.BodyTruncated);
        foreach (var header in new[] { "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n", "HTTP/1.1 200 OK\r\nX: hello\nworld\r\n\r\n", "HTTP/1.1 200 OK\r\n X: folded\r\n\r\n", "HTTP/1.1 200 OK\r\nX: \u0001\r\n\r\n", "HTTP/1.1 200 OK\r\nX:" + new string('x', 32_768) + "\r\n\r\n" })
            Check.Throws<IOException>(() => HttpResponseReader.ParseHeader(Bytes(header)));
        Check.Throws<IOException>(() => Await(reader.ReadAsync(new MemoryStream(Bytes("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\na")), true, () => { }, default)));
        Check.Throws<IOException>(() => Await(reader.ReadAsync(new MemoryStream(Bytes("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nz\r\n")), true, () => { }, default)));
        var exact = Await(reader.ReadAsync(new MemoryStream(Bytes("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10000\r\n" + new string('x', 65_536) + "\r\n0\r\n\r\n")), true, () => { }, default));
        Check.Equal(65_536, exact.Body.Length);
        Check.True(!exact.BodyTruncated);
        var overChunk = Await(reader.ReadAsync(new MemoryStream(Bytes("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10001\r\n" + new string('x', 65_537))), true, () => { }, default));
        Check.Equal(65_536, overChunk.Body.Length);
        Check.True(overChunk.BodyTruncated);
    }

    private static void FixedFetcherRejectsUnverifiedOrIncompleteResponses()
    {
        var endpoint = new FixedHttpsRequest("dns.google", "8.8.8.8", "/resolve?name=example.com&type=A", "application/dns-json");
        var good = new FakeConnectionFactory(() => new FakeConnection("8.8.8.8", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}"));
        Check.Equal("{}", Encoding.ASCII.GetString(Await(new FixedHttpFetcher(good).FetchAsync(endpoint, default))));
        Check.Equal("dns.google", good.Connections.Single().TlsHost);
        Check.True(good.Connections.Single().Wire.Written.Contains("Host: dns.google\r\n", StringComparison.Ordinal));
        foreach (var response in new[]
        {
            "HTTP/1.1 302 Found\r\nLocation: https://elsewhere.example/\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 2\r\n\r\n{}",
            "HTTP/1.1 200 OK\r\nContent-Length: 65537\r\n\r\n" + new string('x', 65_537)
        })
        {
            var invalid = new FakeConnectionFactory(() => new FakeConnection("8.8.8.8", response));
            Check.Throws<IOException>(() => Await(new FixedHttpFetcher(invalid).FetchAsync(endpoint, default)));
            Check.Equal(1, invalid.Calls.Count); // never retry redirects or authentication
            Check.True(invalid.Connections.Single().Disposed);
        }
        var wrong = new FakeConnectionFactory(() => new FakeConnection("1.1.1.1", ""));
        Check.Throws<IOException>(() => Await(new FixedHttpFetcher(wrong).FetchAsync(endpoint, default)));
        Check.True(wrong.Connections.Single().Wire.Written.Length == 0 && wrong.Connections.Single().TlsHost is null);
        var badTls = new FakeConnectionFactory(() => new FakeConnection("8.8.8.8", "") { TlsFailure = true });
        Check.Throws<System.Security.Authentication.AuthenticationException>(() => Await(new FixedHttpFetcher(badTls).FetchAsync(endpoint, default)));
        Check.Equal(0, badTls.Connections.Single().Wire.Written.Length);
    }

    private static void TlsPolicyKeepsSystemTrustWithoutCertificateNetworkDownloads()
    {
        // Inspect the same options factory used by production, without creating a
        // socket, building a certificate chain or invoking any OS network request.
        var options = TlsPolicy.CreateClientOptions("EXAMPLE.com.");
        Check.Equal("example.com", options.TargetHost);
        Check.True(options.RemoteCertificateValidationCallback is null);
        var policy = options.CertificateChainPolicy!;
        Check.True(policy is not null && policy.DisableCertificateDownloads);
        Check.Equal(X509ChainTrustMode.System, policy!.TrustMode);
        Check.Equal(X509RevocationMode.NoCheck, policy.RevocationMode);
        Check.Equal(X509VerificationFlags.NoFlag, policy.VerificationFlags);
        Check.Equal(0, policy.CustomTrustStore.Count);
        Check.Equal(1, policy.ApplicationPolicy.Count);
        Check.Equal("1.3.6.1.5.5.7.3.1", policy.ApplicationPolicy[0].Value);
        policy.DisableCertificateDownloads = false;
        Check.True(TlsPolicy.CreateClientOptions("example.com").CertificateChainPolicy!.DisableCertificateDownloads);
    }

    private static void WebSocketHandshakeIsStrict()
    {
        Check.Equal("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", WebSocketHandshake.ExpectedAccept(Key));
        var valid = WsHeader();
        Check.True(WebSocketHandshake.IsValid(HttpResponseReader.ParseHeader(Bytes(valid)), Key));
        foreach (var invalid in new[] { valid.Replace("101", "200", StringComparison.Ordinal), valid.Replace("Upgrade: websocket", "Upgrade: h2c", StringComparison.Ordinal), valid.Replace("Connection: Upgrade", "Connection: close", StringComparison.Ordinal), valid.Replace("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", "wrong", StringComparison.Ordinal), valid.Replace("\r\n\r\n", "\r\nSec-WebSocket-Protocol: secret\r\n\r\n", StringComparison.Ordinal), valid.Replace("\r\n\r\n", "\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n", StringComparison.Ordinal) })
            Check.True(!WebSocketHandshake.IsValid(HttpResponseReader.ParseHeader(Bytes(invalid)), Key));
        Check.Throws<IOException>(() => HttpResponseReader.ParseHeader(Bytes(valid.Replace("\r\n\r\n", "\r\nSec-WebSocket-Accept: duplicate\r\n\r\n", StringComparison.Ordinal))));
        Check.Throws<ValidationException>(() => WebSocketHandshake.ExpectedAccept("not-a-key"));
    }

    private static void ProbeUsesThreeFixedIpTrialsAndOriginalIdentity()
    {
        var factory = new FakeConnectionFactory(() => new FakeConnection("1.1.1.1", WsHeader()));
        var service = new ProbeService(factory, now: () => Now, websocketKey: () => Key);
        var id = Guid.NewGuid();
        var settings = new ProbeSettings { Mode = ProbeMode.Websocket, Port = 8443, Path = "/node/ws?a=1" };
        var summary = Await(service.ProbeAsync("EXAMPLE.com.", "1.1.1.1", settings, id, default));
        Check.Equal(3, summary.Attempts.Count);
        Check.Equal(3, summary.HealthyCount);
        Check.Equal(id, summary.NetworkId);
        Check.True(!summary.Stale);
        Check.Equal(3, factory.Connections.Count);
        Check.True(factory.Calls.All(c => c.Ip == "1.1.1.1" && c.Port == 8443));
        foreach (var connection in factory.Connections)
        {
            Check.Equal("example.com", connection.TlsHost);
            Check.True(connection.Disposed);
            var request = connection.Wire.Written;
            Check.True(request.StartsWith("GET /node/ws?a=1 HTTP/1.1\r\n", StringComparison.Ordinal));
            Check.True(request.Contains("Host: example.com:8443\r\n", StringComparison.Ordinal));
            Check.True(request.Contains("Sec-WebSocket-Key: " + Key + "\r\n", StringComparison.Ordinal));
            Check.True(!request.Contains("Authorization", StringComparison.OrdinalIgnoreCase) && !request.Contains("Cookie", StringComparison.OrdinalIgnoreCase));
        }
        Check.True(summary.Attempts.All(a => a.Tcp == LayerState.Passed && a.Tls == LayerState.Passed && a.WebSocket == LayerState.Passed && a.TcpMilliseconds >= 0 && a.TlsMilliseconds >= 0 && a.FirstByteMilliseconds >= 0));
    }

    private static void ProbeFailuresNeverBecomeHealthy()
    {
        var tls = new FakeConnectionFactory(() => new FakeConnection("1.1.1.1", WsHeader()) { TlsFailure = true });
        var tlsResult = Await(new ProbeService(tls).ProbeAsync("example.com", "1.1.1.1", new ProbeSettings { Mode = ProbeMode.Websocket }, Guid.NewGuid(), default));
        Check.Equal(3, tlsResult.Attempts.Count);
        Check.Equal(3, tls.Connections.Count);
        Check.True(tlsResult.Attempts.All(a => a.Tls == LayerState.Failed && a.Health != ServiceHealth.Healthy));
        Check.True(tls.Connections.All(c => c.Wire.Written.Length == 0));
        var wrongIp = new FakeConnectionFactory(() => new FakeConnection("8.8.8.8", WsHeader()));
        var wrongResult = Await(new ProbeService(wrongIp).ProbeAsync("example.com", "1.1.1.1", new ProbeSettings(), Guid.NewGuid(), default));
        Check.Equal(3, wrongResult.Attempts.Count);
        Check.Equal(3, wrongIp.Connections.Count);
        Check.Equal(0, wrongResult.HealthyCount);
        Check.True(wrongIp.Connections.All(c => c.TlsHost is null && c.Wire.Written.Length == 0));
        foreach (var (status, health) in new[] { (302, ServiceHealth.Redirect), (403, ServiceHealth.Denied), (404, ServiceHealth.Denied), (429, ServiceHealth.RateLimited), (521, ServiceHealth.OriginError), (526, ServiceHealth.OriginError), (500, ServiceHealth.UnexpectedStatus), (200, ServiceHealth.Healthy) })
        {
            var factory = new FakeConnectionFactory(() => new FakeConnection("1.1.1.1", $"HTTP/1.1 {status} status\r\nContent-Length: 0\r\n\r\n"));
            var settings = new ProbeSettings { Scheme = ProbeScheme.Http, Port = 80, ExpectedStatusCodes = [200, 302, 403, 404, 429, 521, 526] };
            var result = Await(new ProbeService(factory).ProbeAsync("example.com", "1.1.1.1", settings, Guid.NewGuid(), default));
            Check.Equal(3, result.Attempts.Count);
            Check.Equal(3, factory.Connections.Count);
            Check.True(result.Attempts.All(a => a.Health == health && a.Tls == LayerState.NotApplicable));
        }
        var badHandshake = new FakeConnectionFactory(() => new FakeConnection("1.1.1.1", WsHeader().Replace("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", "wrong", StringComparison.Ordinal)));
        var bad = Await(new ProbeService(badHandshake, websocketKey: () => Key).ProbeAsync("example.com", "1.1.1.1", new ProbeSettings { Mode = ProbeMode.Websocket }, Guid.NewGuid(), default));
        Check.Equal(3, bad.Attempts.Count);
        Check.Equal(3, badHandshake.Connections.Count);
        Check.True(bad.Attempts.All(a => a.WebSocket == LayerState.Failed && a.Health != ServiceHealth.Healthy));
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        var cancelled = new FakeConnectionFactory(() => throw new InvalidOperationException("must not connect"));
        Check.Throws<OperationCanceledException>(() => Await(new ProbeService(cancelled).ProbeAsync("example.com", "1.1.1.1", new ProbeSettings(), Guid.NewGuid(), cts.Token)));
        Check.Equal(0, cancelled.Calls.Count);
        using var duringTls = new CancellationTokenSource();
        var interrupted = new FakeConnectionFactory(() => new FakeConnection("1.1.1.1", WsHeader()) { OnAuthenticate = duringTls.Cancel });
        Check.Throws<OperationCanceledException>(() => Await(new ProbeService(interrupted).ProbeAsync("example.com", "1.1.1.1", new ProbeSettings(), Guid.NewGuid(), duringTls.Token)));
        Check.Equal(1, interrupted.Calls.Count);
        Check.True(interrupted.Connections.Single().Disposed && interrupted.Connections.Single().Wire.Written.Length == 0);
    }

    private static void RequestEncodingDoesNotInjectHeaders()
    {
        var request = Encoding.ASCII.GetString(HttpRequestWriter.Create("EXAMPLE.com", new ProbeSettings { Path = "/中文?q=a%2Fb" }));
        Check.True(request.StartsWith("GET /%E4%B8%AD%E6%96%87?q=a%2Fb HTTP/1.1\r\n", StringComparison.Ordinal));
        Check.True(request.Contains("Host: example.com\r\n", StringComparison.Ordinal));
        Check.Throws<ValidationException>(() => HttpRequestWriter.Create("example.com", new ProbeSettings { Path = "/\r\nAuthorization:x" }));
        Check.Throws<ValidationException>(() => HttpRequestWriter.Create("example.com", new ProbeSettings { Path = "/%0d%0aX:y" }));
    }

    private static byte[] Bytes(string value) => Encoding.UTF8.GetBytes(value);
    private static T Await<T>(Task<T> task) => task.GetAwaiter().GetResult();
    private static Candidate DnsCandidate(string ip, int ttl) => new(ip, CandidateSource.Dns) { Dns = new DnsMetadata("untrusted injected label", Now, "A", ttl) };
    private static byte[] CatalogBody(string ipv4 = "104.16.0.0/13") => JsonSerializer.SerializeToUtf8Bytes(new { success = true, result = new { ipv4_cidrs = new[] { ipv4 }, ipv6_cidrs = new[] { "2606:4700::/32" } } });
    private static byte[] DnsBody(int count) => JsonSerializer.SerializeToUtf8Bytes(new { Status = 0, Answer = Enumerable.Range(1, count).Select(i => new { name = "example.com", type = 1, TTL = 60, data = $"8.8.8.{i}" }).ToArray() });
    private static string WsHeader() => "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";

    private sealed class FakeDns(Func<string, string, DnsResolver, IReadOnlyList<Candidate>> query) : IDnsFamilyQuery
    {
        public List<(string Host, string Type, DnsResolver Resolver)> Calls { get; } = [];
        public Task<IReadOnlyList<Candidate>> QueryAsync(string hostname, string recordType, DnsResolver resolver, DateTimeOffset queriedAt, CancellationToken cancellationToken)
        { cancellationToken.ThrowIfCancellationRequested(); lock (Calls) Calls.Add((hostname, recordType, resolver)); return Task.FromResult(query(hostname, recordType, resolver)); }
    }
    private sealed class FakeDirectory(Func<CloudflareDirectory> get) : ICloudflareDirectorySource
    {
        public int Calls { get; private set; }
        public Task<CloudflareDirectory> GetAsync(DnsSelection selection, CancellationToken cancellationToken)
        { cancellationToken.ThrowIfCancellationRequested(); Calls++; return Task.FromResult(get()); }
    }
    private sealed class FakeFetcher(Func<FixedHttpsRequest, byte[]> fetch) : IFixedHttpFetcher
    {
        public List<FixedHttpsRequest> Calls { get; } = [];
        public Task<byte[]> FetchAsync(FixedHttpsRequest request, CancellationToken cancellationToken)
        { cancellationToken.ThrowIfCancellationRequested(); Calls.Add(request); return Task.FromResult(fetch(request)); }
    }
    private sealed class FakeConnectionFactory(Func<FakeConnection> create) : IConnectionFactory
    {
        public List<(string Ip, int Port)> Calls { get; } = [];
        public List<FakeConnection> Connections { get; } = [];
        public Task<INetworkConnection> ConnectAsync(IPAddress address, int port, CancellationToken cancellationToken)
        { cancellationToken.ThrowIfCancellationRequested(); Calls.Add((address.ToString(), port)); var value = create(); Connections.Add(value); return Task.FromResult<INetworkConnection>(value); }
    }
    private sealed class FakeConnection(string ip, string response) : INetworkConnection
    {
        public DuplexMemoryStream Wire { get; } = new(Bytes(response));
        public IPAddress RemoteAddress { get; } = IPAddress.Parse(ip);
        public Stream Stream => Wire;
        public bool TlsFailure { get; init; }
        public Action? OnAuthenticate { get; init; }
        public string? TlsHost { get; private set; }
        public bool Disposed { get; private set; }
        public Task AuthenticateTlsAsync(string hostname, CancellationToken cancellationToken)
        { cancellationToken.ThrowIfCancellationRequested(); TlsHost = hostname; OnAuthenticate?.Invoke(); if (TlsFailure) throw new System.Security.Authentication.AuthenticationException("invalid certificate"); return Task.CompletedTask; }
        public ValueTask DisposeAsync() { Disposed = true; Wire.Dispose(); return ValueTask.CompletedTask; }
    }
    private sealed class DuplexMemoryStream(byte[] response) : Stream
    {
        private readonly MemoryStream input = new(response);
        private readonly MemoryStream output = new();
        public string Written => Encoding.ASCII.GetString(output.ToArray());
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => input.Read(buffer, offset, count);
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) => input.ReadAsync(buffer, cancellationToken);
        public override void Write(byte[] buffer, int offset, int count) => output.Write(buffer, offset, count);
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) => output.WriteAsync(buffer, cancellationToken);
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        protected override void Dispose(bool disposing) { if (disposing) { input.Dispose(); output.Dispose(); } base.Dispose(disposing); }
    }
}
