using System.Text;
using System.Text.Json;
using EdgeSwitch.Core;

namespace EdgeSwitch.Tests;

// Authored before the Core implementation. The developer does not execute this harness:
// functional tests are explicitly reserved for the user by the approved Windows spec.
internal static class CoreTests
{
    public static void Run()
    {
        DomainAndUrlValidation();
        PublicAddresses();
        HostsPreserveBytesAndSeparatorOwnership();
        HostsPreserveAppendedOutsideLineBoundaries();
        HostsRejectConflictsCorruptionAndStalePreviews();
        PortableGoldenDatesAndImportStripping();
        ConfigurationBoundsAndAtomicRoundTrip();
        RankingRequiresFreshStrictCurrentWitnesses();
        ReplacementPreservesIndependentCandidatesWithoutMutation();
        DetectionContextRejectsLateResults();
    }

    private static void DomainAndUrlValidation()
    {
        Check.Equal("www.example.com", DomainValidator.Hostname("WWW.Example.COM."));
        Check.Equal("xn--bcher-kva.example", DomainValidator.Hostname("xn--bcher-kva.example"));
        var bare = DomainValidator.ParseInput("Example.COM");
        Check.Equal("example.com", bare.Hostname);
        Check.Equal(ProbeMode.Websocket, bare.Settings.Mode);
        Check.Equal(ProbeScheme.Https, bare.Settings.Scheme);
        Check.Equal(443, bare.Settings.Port);
        Check.Equal("/", bare.Settings.Path);
        var parsed = DomainValidator.ParseInput("wss://Example.com:8443/node/ws?ed=2048");
        Check.Equal("example.com", parsed.Hostname);
        Check.Equal(8443, parsed.Settings.Port);
        Check.Equal("/node/ws?ed=2048", parsed.Settings.Path);
        Check.Equal(ProbeMode.Websocket, parsed.Settings.Mode);
        Check.Equal(80, DomainValidator.ParseInput("ws://example.com/ws").Settings.Port);
        Check.Equal(443, DomainValidator.ParseInput("https://example.com:000443/").Settings.Port);
        Check.Equal("/a%2Fb?q=%E4%B8%AD", DomainValidator.ParseInput("https://example.com/a%2Fb?q=%E4%B8%AD").Settings.Path);
        foreach (var bad in new[] { "", " example.com", "evil.com\n1.1.1.1 other.com", "a b.com", "*.example.com", "-x.com", "a..com", "foo", "127.0.0.1", "bücher.de", "xn--.example", "ab--x.example", "xn--a.example", "https://user:pass@example.com", "https://@example.com", "https://example.com/#secret", "https://example.com/%0aX", "https://example.com/%", "https://example.com:0/", "https://example.com:65536/", "https://example.com:/", "https://example.com\\x", "https://example.com/%FF", "x.com\u007f" })
            Check.Throws<ValidationException>(() => DomainValidator.ParseInput(bad));
        Check.Throws<ValidationException>(() => new ProbeSettings { Path = "/a b" }.Validate());
        Check.Throws<ValidationException>(() => new ProbeSettings { ExpectedStatusCodes = [] }.Validate());
        var legacy = EdgeJson.Deserialize<ProbeSettings>(Encoding.UTF8.GetBytes("{\"scheme\":\"https\",\"port\":443,\"path\":\"/\",\"expectedStatusCodes\":[200,204]}"));
        Check.Equal(ProbeMode.Http, legacy.Mode);
        Check.Throws<JsonException>(() => EdgeJson.Deserialize<ProbeSettings>(Encoding.UTF8.GetBytes("{\"scheme\":5,\"port\":443,\"path\":\"/\",\"expectedStatusCodes\":[200]}")));
    }

    private static void PublicAddresses()
    {
        Check.Equal("1.1.1.1", IpValidator.Normalize("1.1.1.1"));
        Check.Equal("2606:4700:4700::1111", IpValidator.Normalize("2606:4700:4700:0:0:0:0:1111"));
        Check.Equal(6, IpValidator.Family("2606:4700::1111"));
        Check.Equal("1.1.1.1,8.8.8.8,2606:4700::1111", string.Join(',', IpValidator.ParseBatch("1.1.1.1\n8.8.8.8,1.1.1.1;2606:4700::1111")));
        foreach (var bad in new[] { "127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.0.1", "169.254.1.1", "100.64.0.1", "0.0.0.0", "224.0.0.1", "255.255.255.255", "192.0.2.1", "192.88.99.1", "198.18.0.1", "203.0.113.1", "::", "::1", "fe80::1", "fc00::1", "ff02::1", "2001:db8::1", "2001:1::1", "2002::1", "3fff:1::1", "::ffff:8.8.8.8", "64:ff9b::a00:1", "1.1.1.1 x.com", "1.1.1.1\n", "8.8.8.8%en0", "1.1.1.01", "8.8.8", "0x8080808", "134744072", "2606:4700::1%2" })
            Check.Throws<ValidationException>(() => IpValidator.Normalize(bad));
        Check.Throws<ValidationException>(() => IpValidator.ParseBatch(string.Join(',', Enumerable.Range(1, 65).Select(i => $"8.8.8.{i}"))));
    }

    private static void HostsPreserveBytesAndSeparatorOwnership()
    {
        var mapping = new HostMapping("example.com", "1.1.1.1", "2606:4700::1111");
        foreach (var text in new[] { "", "# untouched\n127.0.0.1 localhost\n", "# windows\r\n127.0.0.1 localhost\r\n", "# no final newline", "# line\r\nlast line", "\uFEFF# BOM\r\n127.0.0.1 localhost\r\n", "\uFEFF", "\uFEFF# BOM without newline", "# comment\r", "9.9.9.9 before.example\r", "# first LF\n# comment\r" })
        {
            var original = Encoding.UTF8.GetBytes(text);
            var document = new HostsDocument(original);
            var updated = document.Replace([mapping]);
            Check.True(updated.AsSpan(0, original.Length).SequenceEqual(original), "Unmanaged prefix bytes must be identical.");
            var parsed = new HostsDocument(updated);
            Check.Equal("1.1.1.1", parsed.Mappings.Single().Ipv4);
            Check.Equal("2606:4700::1111", parsed.Mappings.Single().Ipv6);
            Check.True(parsed.Replace([]).AsSpan().SequenceEqual(original), "Restore must reproduce original bytes, including owned separator and BOM.");
            Check.True(parsed.Replace([mapping]).AsSpan().SequenceEqual(updated), "No-op must preserve every byte.");
        }
        var first = new HostsDocument(Encoding.UTF8.GetBytes("# original without newline")).Replace([mapping]);
        var external = Encoding.UTF8.GetBytes(Encoding.UTF8.GetString(first).Replace(HostsDocument.Begin, "# external insertion\n" + HostsDocument.Begin, StringComparison.Ordinal));
        Check.Equal("# original without newline\n# external insertion\n", Encoding.UTF8.GetString(new HostsDocument(external).Replace([])));
        var withSuffix = first.Concat(Encoding.UTF8.GetBytes("9.9.9.9 other.example # external\n")).ToArray();
        var changed = new HostsDocument(withSuffix).Replace([new HostMapping("example.com", "8.8.8.8")]);
        Check.True(Encoding.UTF8.GetString(changed).EndsWith("9.9.9.9 other.example # external\n", StringComparison.Ordinal));
        Check.Equal<string?>(null, new HostsDocument(changed).Mappings.Single().Ipv6);
        var copySafety = new HostsDocument(first);
        first[0] = (byte)'!';
        var exposed = copySafety.State;
        exposed.Mappings.Clear();
        Check.Equal(1, copySafety.Mappings.Count);
    }

    private static void HostsPreserveAppendedOutsideLineBoundaries()
    {
        var managed = new HostMapping("example.com", "1.1.1.1");
        foreach (var prefix in new[] { "# no final newline", "9.9.9.9 before.example", "# existing\r\n# no final newline", "\uFEFF# existing\r\n# no final newline", "# comment\r", "9.9.9.9 before.example\r" })
        {
            var original = Encoding.UTF8.GetBytes(prefix);
            var initial = new HostsDocument(original);
            var applied = initial.Replace([managed]);
            var suffix = "8.8.8.8 appended.example # external" + initial.Newline;
            var current = new HostsDocument(applied.Concat(Encoding.UTF8.GetBytes(suffix)).ToArray());
            var expected = Encoding.UTF8.GetBytes(prefix + initial.Newline + suffix);
            Check.True(current.Replace([]).AsSpan().SequenceEqual(expected), "Restore must not join a formerly separate external rule onto a prefix comment or mapping.");
            Check.Throws<EdgeSwitchException>(() => current.Replace([managed, new HostMapping("appended.example", "1.0.0.1")]));
            var updated = new HostsDocument(current.Replace([new HostMapping("example.com", "8.8.4.4")]));
            Check.True(updated.Replace([]).AsSpan().SequenceEqual(expected), "A replacement round must retain the same outside line boundary on later restore.");

            var duplicateSuffix = "8.8.8.8 example.com" + initial.Newline;
            var conflict = new HostsDocument(applied.Concat(Encoding.UTF8.GetBytes(duplicateSuffix)).ToArray());
            Check.Throws<EdgeSwitchException>(() => conflict.Replace([managed]));
            Check.Throws<EdgeSwitchException>(() => conflict.Preview(new ChangeRequest { ExpectedDigest = conflict.State.Digest, Mappings = [managed] }));

            foreach (var leadingNewline in new[] { "\n", "\r\n" })
            {
                var separatedSuffix = leadingNewline + suffix;
                var alreadySeparated = new HostsDocument(applied.Concat(Encoding.UTF8.GetBytes(separatedSuffix)).ToArray());
                Check.True(alreadySeparated.Replace([]).AsSpan().SequenceEqual(Encoding.UTF8.GetBytes(prefix + separatedSuffix)), "An outside suffix's own leading newline already preserves the boundary; do not retain a redundant owned separator.");
            }
        }
    }

    private static void HostsRejectConflictsCorruptionAndStalePreviews()
    {
        var rule = new HostMapping("example.com", "1.1.1.1");
        foreach (var line in new[] { "8.8.8.8 example.com\n", "8.8.8.8 x.com EXAMPLE.COM. # note\n", "\uFEFF8.8.8.8 example.com\r\n" })
            Check.Throws<EdgeSwitchException>(() => new HostsDocument(Encoding.UTF8.GetBytes(line)).Replace([rule]));
        var document = new HostsDocument([]);
        var valid = Encoding.UTF8.GetString(document.Replace([rule]));
        foreach (var corrupt in new[] { HostsDocument.Begin, HostsDocument.End, valid + valid, valid.Replace(HostsDocument.End, "# END EdgeSwitch Managed Hosts v2", StringComparison.Ordinal), valid.Replace(HostsDocument.AppId, "# unknown", StringComparison.Ordinal), valid.Replace("1.1.1.1\texample.com", "1.1.1.1\texample.com extra.com", StringComparison.Ordinal) })
            Check.Throws<EdgeSwitchException>(() => new HostsDocument(Encoding.UTF8.GetBytes(corrupt)));
        Check.Throws<EdgeSwitchException>(() => new HostsDocument([0xff, 0xfe, 0x61, 0x00]));
        Check.Throws<EdgeSwitchException>(() => new HostsDocument([0xff]));
        Check.Throws<EdgeSwitchException>(() => new HostsDocument([0x00]));
        Check.Throws<EdgeSwitchException>(() => new HostsDocument(new byte[1_048_577]));
        Check.Throws<EdgeSwitchException>(() => document.Replace([rule, rule]));
        var preview = document.Preview(new ChangeRequest { ExpectedDigest = document.State.Digest, Mappings = [rule] });
        Check.Equal("+ 1.1.1.1\texample.com", preview.Diff);
        Check.Throws<EdgeSwitchException>(() => document.Preview(new ChangeRequest { ExpectedDigest = new string('a', 64), Mappings = [rule] }));
        Check.Throws<EdgeSwitchException>(() => document.Preview(new ChangeRequest { Version = 2, ExpectedDigest = document.State.Digest, Mappings = [rule] }));
        Check.Throws<EdgeSwitchException>(() => RequestValidator.Validate(new ChangeRequest { ExpectedDigest = "not-a-sha256", Mappings = [rule] }));
        Check.Throws<EdgeSwitchException>(() => RequestValidator.Validate(new ChangeRequest { ExpectedDigest = document.State.Digest, Action = (ChangeAction)999 }));
    }

    private static void PortableGoldenDatesAndImportStripping()
    {
        var fixture = File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "fixtures", "swift-portable-v1.json"));
        var decoded = EdgeJson.Deserialize<StoreSnapshot>(fixture);
        var candidate = decoded.Domains.Single().Candidates.Single();
        Check.Equal(EdgeJson.SwiftEpoch.AddSeconds(0.125), candidate.AddedAt);
        Check.Equal(EdgeJson.SwiftEpoch.AddDays(1), candidate.Dns!.QueriedAt);
        Check.Equal("https://api.cloudflare.com/client/v4/ips", candidate.Cdn!.SourceUrl);
        var exported = ConfigurationStore.Export(decoded.Domains);
        using var exportJson = JsonDocument.Parse(exported);
        var exportedCandidate = exportJson.RootElement.GetProperty("domains")[0].GetProperty("candidates")[0];
        Check.Equal(JsonValueKind.Number, exportedCandidate.GetProperty("addedAt").ValueKind);
        Check.Equal(0.125, exportedCandidate.GetProperty("addedAt").GetDouble());
        Check.True(exportedCandidate.GetProperty("cdn").TryGetProperty("sourceURL", out _));
        Check.True(!exportedCandidate.GetProperty("cdn").TryGetProperty("sourceUrl", out _));
        var execution = EdgeJson.Deserialize<StoreSnapshot>(File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "fixtures", "swift-local-v1-execution-state.json")));
        var network = execution.Domains.Single().Candidates.Single().Result!.NetworkId;
        Check.Equal(Guid.Parse("33333333-3333-3333-3333-333333333333"), network);
        var imported = ConfigurationStore.PreviewImport(File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "fixtures", "swift-local-v1-execution-state.json")));
        Check.True(imported[0].Id != execution.Domains[0].Id);
        Check.True(imported[0].Candidates[0].Id != execution.Domains[0].Candidates[0].Id);
        Check.Equal(CandidateSource.Imported, imported[0].Candidates[0].Source);
        Check.Equal<string?>(null, imported[0].DesiredIPv4);
        Check.Equal<ProbeSummary?>(null, imported[0].Candidates[0].Result);
        using var stripped = JsonDocument.Parse(ConfigurationStore.Export(execution.Domains));
        var root = stripped.RootElement;
        Check.True(!root.TryGetProperty("pending", out _) && !root.TryGetProperty("undo", out _));
        Check.True(!root.GetProperty("domains")[0].TryGetProperty("desiredIPv4", out _));
        Check.True(!root.GetProperty("domains")[0].GetProperty("candidates")[0].TryGetProperty("result", out _));
        Check.Throws<JsonException>(() => EdgeJson.Deserialize<StoreSnapshot>(Encoding.UTF8.GetBytes("{\"domains\":[]}")));
        Check.Throws<JsonException>(() => EdgeJson.Deserialize<StoreSnapshot>(Encoding.UTF8.GetBytes("{\"version\":1,\"version\":2,\"domains\":[]}")));
        Check.Equal(EdgeJson.SwiftEpoch.AddSeconds(-0.125), EdgeJson.Deserialize<DateTimeOffset>(Encoding.UTF8.GetBytes("-0.125")));
        Check.Throws<EdgeSwitchException>(() => ConfigurationStore.PreviewImport(Encoding.UTF8.GetBytes("{\"version\":2,\"domains\":[]}")));
        Check.Throws<EdgeSwitchException>(() => ConfigurationStore.PreviewImport(new byte[524_289]));
        Check.Throws<JsonException>(() => EdgeJson.Deserialize<Candidate>(Encoding.UTF8.GetBytes("{\"id\":\"22222222-2222-2222-2222-222222222222\",\"ip\":\"1.1.1.1\",\"source\":\"dns\",\"addedAt\":\"2001-01-01T00:00:00Z\"}")));
    }

    private static void ConfigurationBoundsAndAtomicRoundTrip()
    {
        var domain = new DomainRecord("Example.COM.") { Candidates = [new Candidate("1.1.1.1")], DesiredIPv4 = "1.1.1.1" };
        var validated = ConfigurationStore.Validate([domain]);
        Check.Equal("example.com", validated.Single().Hostname);
        Check.Equal("Example.COM.", domain.Hostname);
        Check.Throws<EdgeSwitchException>(() => ConfigurationStore.Validate([domain, domain]));
        Check.Throws<EdgeSwitchException>(() => ConfigurationStore.Validate([domain with { Note = new string('x', 2001) }]));
        Check.Throws<EdgeSwitchException>(() => ConfigurationStore.Validate([domain with { DesiredIPv4 = "8.8.8.8" }]));
        var oldSummary = new ProbeSummary([new ProbeAttempt { Date = EdgeJson.SwiftEpoch }], Guid.NewGuid());
        var withResult = domain with { Candidates = [domain.Candidates[0] with { Result = oldSummary }] };
        Check.True(ConfigurationStore.Validate([withResult], EdgeJson.SwiftEpoch.AddSeconds(301))[0].Candidates[0].Result!.Stale);
        Check.True(!oldSummary.Stale);
        var folder = Path.Combine(Path.GetTempPath(), "EdgeSwitch-CoreTests-" + Guid.NewGuid().ToString("N"));
        try
        {
            var store = new ConfigurationStore(folder);
            store.Save(new StoreSnapshot { Domains = [domain] });
            var loaded = store.Load();
            Check.Equal("example.com", loaded.Domains.Single().Hostname);
            var path = Path.Combine(folder, "configuration-v1.json");
            var corrupt = Encoding.UTF8.GetBytes("{corrupt evidence");
            File.WriteAllBytes(path, corrupt);
            Check.Throws<JsonException>(() => store.Load());
            Check.True(File.ReadAllBytes(path).AsSpan().SequenceEqual(corrupt));
        }
        finally { if (Directory.Exists(folder)) Directory.Delete(folder, recursive: true); }
    }

    private static void RankingRequiresFreshStrictCurrentWitnesses()
    {
        var now = new DateTimeOffset(2026, 10, 11, 0, 0, 0, TimeSpan.Zero);
        var network = Guid.NewGuid();
        Candidate Good(string ip, double latency = 10) => new(ip, CandidateSource.Dns)
        {
            Result = new ProbeSummary([new ProbeAttempt { Date = now, ConnectedIp = ip, Tcp = LayerState.Passed, Tls = LayerState.Passed, Http = LayerState.Passed, StatusCode = 200, Health = ServiceHealth.Healthy, FirstByteMilliseconds = latency, TcpMilliseconds = latency / 2 }], network)
        };
        var good = Good("8.8.8.8", 100);
        var faster = Good("1.1.1.1", 20);
        var tied = Good("1.0.0.1", 20);
        var lessReliable = Good("8.8.4.4", 1);
        lessReliable.Result!.Attempts.Add(new ProbeAttempt { Date = now });
        var domain = new DomainRecord("example.com") { Candidates = [lessReliable, good, faster, tied] };
        var ips = domain.Candidates.Select(c => c.Ip).ToArray();
        Check.Equal("1.0.0.1,1.1.1.1,8.8.8.8,8.8.4.4", string.Join(',', CandidateRanking.Rank(domain, ips, network, now).Select(c => c.Ip)));
        Check.Equal(0, CandidateRanking.Rank(domain, [], network, now).Count);
        Check.Equal(0, CandidateRanking.Rank(domain, ips, Guid.NewGuid(), now).Count);
        Check.Equal(0, CandidateRanking.Rank(domain, ips, network, now.AddSeconds(301)).Count);
        foreach (var mutate in new Action<ProbeAttempt>[] { a => a.Tls = LayerState.Failed, a => a.ConnectedIp = "1.1.1.1", a => a.StatusCode = 403, a => a.StatusCode = 404, a => a.Http = LayerState.Unavailable, a => a.Error = "not healthy", a => a.FirstByteMilliseconds = double.NaN, a => a.Date = now.AddSeconds(301) })
        {
            var invalid = Good("8.8.8.8");
            mutate(invalid.Result!.Attempts[0]);
            Check.Equal(0, CandidateRanking.Rank(domain with { Candidates = [invalid] }, ips, network, now).Count);
        }
        var ws = Good("8.8.8.8");
        var wsDomain = domain with { Settings = new ProbeSettings { Mode = ProbeMode.Websocket }, Candidates = [ws] };
        Check.Equal(0, CandidateRanking.Rank(wsDomain, ips, network, now).Count);
        ws.Result!.Attempts[0].StatusCode = 101;
        ws.Result.Attempts[0].WebSocket = LayerState.Passed;
        Check.Equal(1, CandidateRanking.Rank(wsDomain, ips, network, now).Count);
        ws.Result.Stale = true;
        Check.Equal(0, CandidateRanking.Rank(wsDomain, ips, network, now).Count);
    }

    private static void ReplacementPreservesIndependentCandidatesWithoutMutation()
    {
        var manual = new Candidate("8.8.8.8") { Result = new ProbeSummary([], Guid.NewGuid()) };
        var imported = new Candidate("8.8.4.4", CandidateSource.Imported);
        var automatic = new Candidate("104.16.0.1", CandidateSource.Dns);
        var old = new Candidate("104.16.0.2", CandidateSource.Cdn);
        var domain = new DomainRecord("example.com") { Candidates = [manual, imported, automatic, old], DesiredIPv4 = old.Ip };
        var fresh = new DnsMetadata("fixture fresh", EdgeJson.SwiftEpoch, "A", 60);
        var updated = CandidateSetUpdater.ReplaceAutomatic(domain, [new Candidate("8.8.8.8", CandidateSource.Dns) { Dns = fresh, DnsSources = [fresh] }, new Candidate("104.16.0.1", CandidateSource.Dns), new Candidate("104.16.0.3", CandidateSource.Cdn)]);
        Check.Equal("8.8.8.8,8.8.4.4,104.16.0.1,104.16.0.3", string.Join(',', updated.Candidates.Select(c => c.Ip)));
        Check.Equal(manual.Id, updated.Candidates[0].Id);
        Check.Equal(CandidateSource.Manual, updated.Candidates[0].Source);
        Check.Equal(automatic.Id, updated.Candidates[2].Id);
        Check.True(updated.Candidates[0].Result!.Stale);
        Check.True(!manual.Result!.Stale, "Transformation must not mutate nested source records.");
        Check.Equal<string?>(null, updated.DesiredIPv4);
        Check.Equal(old.Ip, domain.DesiredIPv4);
        var full = domain with { Candidates = Enumerable.Range(1, 64).Select(i => new Candidate($"8.8.8.{i}")).ToList(), DesiredIPv4 = null };
        Check.Throws<EdgeSwitchException>(() => CandidateSetUpdater.ReplaceAutomatic(full, [new Candidate("104.16.0.1", CandidateSource.Dns)]));
        Check.Equal(64, CandidateSetUpdater.ReplaceAutomatic(full, [new Candidate("8.8.8.1", CandidateSource.Dns)]).Candidates.Count);
        Check.Throws<EdgeSwitchException>(() => CandidateSetUpdater.ReplaceAutomatic(domain, [new Candidate("1.1.1.1", CandidateSource.Manual)]));
    }

    private static void DetectionContextRejectsLateResults()
    {
        var network = Guid.NewGuid();
        var domain = new DomainRecord("example.com");
        var context = new DetectionContext(domain, network);
        Check.True(context.IsCurrent(domain, network));
        Check.True(!context.IsCurrent(domain, Guid.NewGuid()));
        Check.True(!context.IsCurrent(domain with { Hostname = "changed.example" }, network));
        domain.Settings.Path = "/changed";
        Check.True(!context.IsCurrent(domain, network), "Context must capture settings, not retain a mutable reference.");
    }
}
