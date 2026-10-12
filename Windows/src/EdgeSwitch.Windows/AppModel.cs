using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Windows.Threading;
using EdgeSwitch.Core;
using EdgeSwitch.Network;
using EdgeSwitch.Platform;

namespace EdgeSwitch.Windows;

public sealed record Activity(DateTimeOffset Time, string Category, string Message);

public sealed class AppModel : IDisposable
{
    private readonly IDiscoveryService? discovery;
    private readonly IProbeService? probe;
    private readonly ConfigurationStore? store;
    private readonly LocalStateStore? localStore;
    private readonly Dispatcher dispatcher;
    private DispatcherTimer? expiryTimer;
    private readonly Dictionary<Guid, HashSet<string>> witnesses = [];
    private CancellationTokenSource? detection;
    private LocalState local = new();
    private bool storageReady = true;
    private long generation;
    private (Guid RequestId, Guid DomainId, string Ip, DetectionContext Context)? previewProof;
    public event Action? Changed;
    public List<DomainRecord> Domains { get; private set; } = [];
    public List<Activity> Activities { get; } = [];
    public ManagedState? Actual { get; private set; }
    public Guid NetworkId { get; private set; } = Guid.NewGuid();
    public DomainRecord? Selected => Domains.FirstOrDefault(d => d.Id == local.SelectedId) ?? Domains.FirstOrDefault();
    public DnsSelection Dns => local.Dns;
    public bool IsFixture { get; }
    public bool Busy { get; private set; }
    public bool Detecting => detection is not null;
    public bool HasPending => local.Pending is not null;
    public Guid? PendingRequestId => local.Pending?.Request.Id;
    public bool CanUndo => !Busy && !HasPending && local.Undo is not null && Actual?.ManagedDigest == local.Undo.AfterManagedDigest;
    public string Message { get; private set; } = "就绪";
    public string? Error { get; private set; }
    public List<string> Warnings { get; private set; } = [];
    public string Progress { get; private set; } = "";
    public HashSet<Guid> SelectedCandidates { get; } = [];
    public HostMapping? Current => Actual?.Mappings.FirstOrDefault(m => m.Hostname == Selected?.Hostname);
    public List<Candidate> Routes => Selected is not { } domain ? [] : IsFixture ? domain.Candidates :
        CandidateRanking.Rank(domain, witnesses.GetValueOrDefault(domain.Id) ?? [], NetworkId, DateTimeOffset.UtcNow);

    private AppModel(bool fixture, IDiscoveryService? discovery = null, IProbeService? probe = null, ConfigurationStore? store = null, LocalStateStore? localStore = null)
    {
        IsFixture = fixture; this.discovery = discovery; this.probe = probe; this.store = store; this.localStore = localStore;
        dispatcher = Dispatcher.CurrentDispatcher;
    }
    public static AppModel Production()
    {
        var path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "EdgeSwitch");
        var model = new AppModel(false, new DiscoveryService(), new ProbeService(), new ConfigurationStore(path), new LocalStateStore(path));
        try { model.Domains = model.store!.Load().Domains; model.local = model.localStore!.Load(); }
        catch (Exception ex) { model.storageReady = false; model.Fail("配置加载失败；原文件未改动。" + ex.Message); }
        model.Reconcile();
        NetworkChange.NetworkAddressChanged += model.NetworkChanged;
        model.expiryTimer = new DispatcherTimer(TimeSpan.FromSeconds(15), DispatcherPriority.Background, (_, _) => model.ExpireResults(), model.dispatcher);
        model.expiryTimer.Start();
        return model;
    }
    public static AppModel Fixture()
    {
        var model = new AppModel(true); // No storage, network or elevation clients exist in this object graph.
        var domain = new DomainRecord("edgeswitch-check.example") { Settings = new ProbeSettings { Mode = ProbeMode.Websocket, Path = "/ws" } };
        foreach (var (ip, latency, source) in new[] { ("104.16.1.1", 50d, CandidateSource.Dns), ("104.17.1.1", 95d, CandidateSource.Cdn) })
            domain.Candidates.Add(new Candidate(ip, source) { Result = new ProbeSummary([new ProbeAttempt { ConnectedIp = ip, Tcp = LayerState.Passed, Tls = LayerState.Passed, Http = LayerState.Passed, WebSocket = LayerState.Passed, StatusCode = 101, Health = ServiceHealth.Healthy, TcpMilliseconds = latency - 8, TlsMilliseconds = latency - 3, FirstByteMilliseconds = latency }], model.NetworkId) });
        model.Domains = [domain]; model.local.SelectedId = domain.Id;
        model.Actual = new ManagedState("fixture", [new HostMapping(domain.Hostname, "104.19.1.1")], "fixture");
        return model;
    }
    public void Select(Guid id)
    {
        if (Busy || !Domains.Any(d => d.Id == id)) return;
        local.SelectedId = id; SelectedCandidates.Clear(); if (!IsFixture) SaveLocal(); Raise();
    }
    public void SetDns(DnsSelection selection)
    { EnsureIdle(); if (!Enum.IsDefined(selection)) throw new ArgumentException("DNS 选择无效"); if (local.Dns == selection) return;
        local.Dns = selection; generation++; previewProof = null; witnesses.Clear();
        foreach (var candidate in Domains.SelectMany(d => d.Candidates)) if (candidate.Result is not null) candidate.Result.Stale = true;
        SaveLocal(); Raise(); }

    public void SaveDomain(DomainRecord domain, bool adding)
    {
        EnsureIdle(); var validated = ConfigurationStore.Validate([domain])[0];
        if (Domains.Any(d => d.Id != domain.Id && d.Hostname == validated.Hostname)) throw new InvalidOperationException("此域名已存在");
        var original = Domains.FirstOrDefault(d => d.Id == domain.Id);
        if (!adding && original is null) throw new InvalidOperationException("域名已移除");
        if (original is not null && original.Hostname != validated.Hostname && Actual?.Mappings.Any(m => m.Hostname == original.Hostname) == true)
            throw new InvalidOperationException("请先恢复此域名，再修改域名地址");
        foreach (var candidate in validated.Candidates) if (candidate.Result is not null) candidate.Result.Stale = true;
        witnesses.Remove(validated.Id); generation++;
        var updated = Domains.Where(d => d.Id != validated.Id).ToList(); updated.Add(validated);
        SaveDomains(updated); local.SelectedId = validated.Id; SaveLocal(); Raise();
    }
    public void RemoveDomain()
    {
        EnsureIdle(); if (Selected is not { } domain) return;
        Reconcile();
        if (Actual is null) throw new InvalidOperationException("当前系统规则未知，请先核对");
        if (Current is not null) throw new InvalidOperationException("请先恢复此域名的系统解析");
        SaveDomains(Domains.Where(d => d.Id != domain.Id).ToList()); witnesses.Remove(domain.Id); local.SelectedId = Domains.FirstOrDefault()?.Id;
        SaveLocal(); Raise();
    }
    public void AddCandidates(string input)
    {
        EnsureIdle(); var domain = Selected ?? throw new InvalidOperationException("请先添加域名");
        var ips = IpValidator.ParseBatch(input);
        var updated = domain with { Candidates = domain.Candidates.Concat(ips.Where(ip => !domain.Candidates.Any(c => c.Ip == ip)).Select(ip => new Candidate(ip))).ToList() };
        SaveDomains(Domains.Select(d => d.Id == updated.Id ? updated : d).ToList()); Raise();
    }
    public void RemoveCandidates()
    {
        EnsureIdle(); if (Selected is not { } domain) return;
        var updated = domain with { Candidates = domain.Candidates.Where(c => !SelectedCandidates.Contains(c.Id)).ToList(), DesiredIPv4 = null, DesiredIPv6 = null };
        SaveDomains(Domains.Select(d => d.Id == updated.Id ? updated : d).ToList()); witnesses.Remove(domain.Id); SelectedCandidates.Clear(); Raise();
    }
    public void Import(byte[] data)
    {
        EnsureIdle(); var incoming = ConfigurationStore.PreviewImport(data);
        if (incoming.Any(d => Domains.Any(old => old.Hostname == d.Hostname))) throw new InvalidOperationException("导入包含已存在域名，请先调整重复项；没有覆盖原配置");
        SaveDomains(Domains.Concat(incoming).ToList()); Raise();
    }
    public byte[] Export() { EnsureProduction(); return ConfigurationStore.Export(Domains); }

    public async Task FindAsync(bool advancedOnly = false, bool selectedOnly = false, bool dnsOnly = false)
    {
        EnsureIdle(); var domain = Selected ?? throw new InvalidOperationException("请先添加域名");
        var context = new DetectionContext(domain, NetworkId); var epoch = ++generation;
        var cancellation = new CancellationTokenSource(); detection = cancellation; Busy = true;
        Error = null; Warnings = []; Progress = dnsOnly ? "获取 DNS…" : advancedOnly ? "检测候选…" : "获取候选…";
        witnesses.Remove(domain.Id);
        foreach (var candidate in domain.Candidates) if (candidate.Result is not null) candidate.Result.Stale = true;
        Raise();
        try
        {
            List<string> targets;
            if (advancedOnly)
                targets = domain.Candidates.Where(c => !selectedOnly || SelectedCandidates.Contains(c.Id)).Select(c => c.Ip).ToList();
            else
            {
                var report = dnsOnly ? await ((DiscoveryService)discovery!).DiscoverDnsOnlyAsync(domain.Hostname, Dns, cancellation.Token) : await discovery!.DiscoverAsync(domain.Hostname, Dns, cancellation.Token);
                cancellation.Token.ThrowIfCancellationRequested();
                if (epoch != generation || !context.IsCurrent(Domains.FirstOrDefault(d => d.Id == domain.Id), NetworkId)) return;
                var updated = CandidateSetUpdater.ReplaceAutomatic(domain, report.Candidates);
                SaveDomains(Domains.Select(d => d.Id == domain.Id ? updated : d).ToList());
                Warnings = report.Warnings; targets = report.Candidates.Select(c => c.Ip).ToList();
                if (dnsOnly) { Message = $"已取得 {targets.Count} 个 DNS 地址"; return; }
            }
            if (targets.Count == 0) throw new InvalidOperationException("没有待检测候选");
            var done = 0; var network = NetworkId;
            Progress = $"实测 0 / {targets.Count}"; Raise();
            await Parallel.ForEachAsync(targets, new ParallelOptions { MaxDegreeOfParallelism = ProbeLimits.Concurrency, CancellationToken = cancellation.Token }, async (ip, token) =>
            {
                var result = await probe!.ProbeAsync(domain.Hostname, ip, domain.Settings, network, token);
                await dispatcher.InvokeAsync(() =>
                {
                    var current = Domains.FirstOrDefault(d => d.Id == domain.Id);
                    if (token.IsCancellationRequested || epoch != generation || !context.IsCurrent(current, NetworkId)) return;
                    var candidate = current!.Candidates.FirstOrDefault(c => c.Ip == ip);
                    if (candidate is not null) candidate.Result = result;
                    Progress = $"实测 {++done} / {targets.Count}"; Raise();
                });
            });
            cancellation.Token.ThrowIfCancellationRequested();
            if (epoch == generation && context.IsCurrent(Domains.FirstOrDefault(d => d.Id == domain.Id), NetworkId))
            {
                if (!advancedOnly) witnesses[domain.Id] = targets.ToHashSet(StringComparer.Ordinal);
                SaveDomains(Domains); Message = $"检测完成 · {Routes.Count} 条自动可用线路"; Log("detect", Message);
            }
        }
        catch (OperationCanceledException) { witnesses.Remove(domain.Id); Message = "已取消，未改变系统规则"; }
        catch (Exception ex) { witnesses.Remove(domain.Id); Fail(ex.Message); }
        finally
        {
            if (ReferenceEquals(detection, cancellation)) detection = null;
            cancellation.Dispose(); Busy = false; Progress = ""; Raise();
        }
    }
    public void Cancel()
    {
        if (detection is null) return;
        generation++; previewProof = null; witnesses.Clear();
        foreach (var candidate in Domains.SelectMany(d => d.Candidates)) if (candidate.Result is not null) candidate.Result.Stale = true;
        detection.Cancel(); Raise();
    }
    public bool IsHealthy(Candidate candidate) => IsFixture || (Selected is { } domain && CandidateRanking.Rank(domain, [candidate.Ip], NetworkId, DateTimeOffset.UtcNow).Count > 0);
    private ChangePreview SnapshotPreview(HostsDocument document, IEnumerable<HostMapping> mappings, ChangeAction action)
        => document.Preview(new ChangeRequest(document.State.Digest, mappings.ToList(), action));
    public ChangePreview PreviewSwitch(Candidate candidate)
    {
        EnsureIdle(); var domain = Selected ?? throw new InvalidOperationException("请选择域名");
        if (!IsHealthy(candidate)) throw new InvalidOperationException("此线路未通过当前网络与设置的检测，请重新检测");
        var document = SystemHosts.ReadDocument();
        var mapping = IpValidator.Family(candidate.Ip) == 4 ? new HostMapping(domain.Hostname, candidate.Ip) : new HostMapping(domain.Hostname, ipv6: candidate.Ip);
        var preview = SnapshotPreview(document, document.Mappings.Where(m => m.Hostname != domain.Hostname).Append(mapping), ChangeAction.Apply);
        previewProof = (preview.Request.Id, domain.Id, candidate.Ip, new DetectionContext(domain, NetworkId));
        return preview;
    }
    public ChangePreview PreviewRestore(bool all)
    {
        EnsureIdle(allowPending: true); Reconcile();
        if (local.Pending is not null && WriterMayBeRunning(local.Pending)) throw new InvalidOperationException("此前写入进程仍在运行，请稍后核对");
        if (!all && Selected is null) throw new InvalidOperationException("请选择需要恢复的域名");
        var document = SystemHosts.ReadDocument();
        var mappings = all ? [] : document.Mappings.Where(m => m.Hostname != Selected?.Hostname).ToList();
        return SnapshotPreview(document, mappings, ChangeAction.Restore);
    }
    public ChangePreview PreviewUndo()
    {
        EnsureIdle(); Reconcile();
        var document = SystemHosts.ReadDocument();
        if (local.Undo is null || document.State.ManagedDigest != local.Undo.AfterManagedDigest)
            throw new InvalidOperationException("当前管理规则已变化，不能用旧记录撤销");
        return SnapshotPreview(document, local.Undo.Before, ChangeAction.Undo);
    }
    private void ValidatePreviewProof(ChangePreview preview)
    {
        if (preview.Request.Action != ChangeAction.Apply) return;
        if (previewProof is not { } proof || proof.RequestId != preview.Request.Id)
            throw new InvalidOperationException("请重新预览切换");
        var domain = Domains.FirstOrDefault(d => d.Id == proof.DomainId);
        if (!proof.Context.IsCurrent(domain, NetworkId) || domain is null ||
            CandidateRanking.Rank(domain, [proof.Ip], NetworkId, DateTimeOffset.UtcNow).Count == 0)
            throw new InvalidOperationException("网络、设置或检测有效期已变化，请重新检测；未写入");
    }
    public async Task CommitAsync(ChangePreview preview)
    {
        EnsureIdle(allowPending: preview.Request.Action == ChangeAction.Restore);
        ValidatePreviewProof(preview);
        if (local.Pending is not null && WriterMayBeRunning(local.Pending)) throw new InvalidOperationException("系统变更仍在执行");
        var current = SystemHosts.ReadDocument();
        if (current.State.Digest != preview.Request.ExpectedDigest) throw new InvalidOperationException("hosts 已变化，请重新生成预览；未写入");
        current.Preview(preview.Request);
        var prior = local.Pending;
        if (prior is not null) localStore!.ArchiveResolved(prior, preview.Request.Id);
        var pending = new PendingWrite { Request = preview.Request, Before = current.State, ExpectedAfterDigest = HostsDocument.Digest(current.Replace(preview.After)) };
        local.Pending = pending;
        try { SaveLocal(); } catch { local.Pending = prior; throw; }
        Busy = true; Error = null; Progress = "等待系统授权…"; Raise();
        try
        {
            var response = await new ElevationClient().CommitAsync(preview.Request, pid =>
            {
                // Recheck after UAC: consent may have been open long enough for evidence to expire.
                ValidatePreviewProof(preview);
                // Persist the child identity before sending any request bytes.
                pending.WriterPid = pid; SaveLocal(); Progress = "正在更新系统规则…"; Raise();
            }, beforeRequestSend: () => ValidatePreviewProof(preview));
            if (response.Status is WriterStatus.Cancelled or WriterStatus.NotWritten)
            {
                local.Pending = prior; SaveLocal(); Message = response.Error ?? "本次未写入";
                if (response.Status == WriterStatus.NotWritten) Fail(Message); else Log("cancel", Message);
            }
            else if (response.Status == WriterStatus.Committed && response.Receipt is { ReadbackVerified: true } receipt && receipt.Id == preview.Request.Id)
            {
                Actual = SystemHosts.Read();
                local.Undo = new UndoState { Before = pending.Before.Mappings, AfterManagedDigest = receipt.State.ManagedDigest, RequestId = receipt.Id };
                local.Pending = null; SaveLocal();
                var completed = !receipt.Written ? "已核对，无需变更" : preview.Request.Action switch
                { ChangeAction.Restore => "已恢复系统解析，请重连客户端", ChangeAction.Undo => "已撤销上次变更，请重连客户端", _ => "已切换，请重连客户端" };
                Message = Actual.Digest == receipt.State.Digest ? receipt.Warning ?? completed : "本次已完成，其后规则发生外部变化，请核对当前状态";
                Log("write", Message);
            }
            else { Fail(response.Error ?? "系统结果需核对；不会自动重试"); Reconcile(); }
        }
        catch (Exception ex) { Fail("变更结果需要核对：" + ex.Message); }
        finally { previewProof = null; Busy = false; Progress = ""; Raise(); }
    }
    public void Reconcile()
    {
        if (IsFixture) return;
        try
        {
            Actual = SystemHosts.Read();
            if (local.Pending is { } pending)
            {
                var result = TransactionJournal.ReadResult(pending.Request.Id);
                var decision = Recovery.Classify(pending, Actual, result, WriterMayBeRunning(pending));
                Message = decision.Message;
                if (decision.Kind is RecoveryKind.Committed or RecoveryKind.ChangedAfterCommit)
                {
                    local.Undo = new UndoState { Before = pending.Before.Mappings, AfterManagedDigest = result!.State!.ManagedDigest, RequestId = pending.Request.Id };
                    local.Pending = null; SaveLocal(); Error = null;
                }
                else if (decision.Kind == RecoveryKind.NotWritten) { local.Pending = null; SaveLocal(); Error = null; }
                else Error = decision.Message;
            }
        }
        catch (Exception ex) { Actual = null; Fail("读取／核对失败：" + ex.Message); }
        Raise();
    }
    private static bool WriterMayBeRunning(PendingWrite pending)
    {
        if (pending.WriterPid is not { } pid) return false; // No request can be sent until child PID was saved.
        try
        {
            using var process = Process.GetProcessById(pid);
            return !process.HasExited && process.StartTime.ToUniversalTime() >= pending.PreparedAt.UtcDateTime.AddSeconds(-2) && process.ProcessName == "EdgeSwitch.Writer";
        }
        catch (ArgumentException) { return false; }
        catch { return true; } // Inability to query an elevated child is not proof it stopped.
    }
    public Task<string> ReadSystemResolutionAsync() => RunSystemCheckAsync("读取系统解析…", TimeSpan.FromSeconds(10), async (domain, network, token) =>
    {
        var addresses = await System.Net.Dns.GetHostAddressesAsync(domain.Hostname, token);
        return string.Join(Environment.NewLine, addresses.Select(a => a.ToString()));
    });
    public Task<string> ProbeSystemAsync() => RunSystemCheckAsync("检测系统解析地址…", TimeSpan.FromSeconds(65), async (domain, network, token) =>
    {
        var addresses = await System.Net.Dns.GetHostAddressesAsync(domain.Hostname, token);
        var results = new List<string>();
        foreach (var address in addresses.Take(2))
        {
            var ip = IpValidator.Normalize(address.ToString());
            var summary = await probe!.ProbeAsync(domain.Hostname, ip, domain.Settings, network, token);
            results.Add($"{ip}  {summary.HealthyCount}/{summary.Attempts.Count}  {summary.Latest?.Error ?? summary.Latest?.Health.ToString()}");
        }
        return string.Join(Environment.NewLine, results);
    });
    private async Task<string> RunSystemCheckAsync(string title, TimeSpan limit, Func<DomainRecord, Guid, CancellationToken, Task<string>> operation)
    {
        EnsureIdle(); var domain = Selected ?? throw new InvalidOperationException("请选择域名");
        var context = new DetectionContext(domain, NetworkId); var epoch = ++generation; var network = NetworkId;
        using var cancellation = new CancellationTokenSource(limit); detection = cancellation;
        Busy = true; Progress = title; Raise();
        try
        {
            var result = await operation(domain, network, cancellation.Token);
            cancellation.Token.ThrowIfCancellationRequested();
            if (epoch != generation || !context.IsCurrent(Domains.FirstOrDefault(d => d.Id == domain.Id), NetworkId))
                throw new OperationCanceledException("检测上下文已变化");
            return result;
        }
        catch (OperationCanceledException) { return "已取消或超时；旧检测结果未采用，系统规则未改变。"; }
        finally { if (ReferenceEquals(detection, cancellation)) detection = null; Busy = false; Progress = ""; Raise(); }
    }
    public string Diagnostics() => string.Join(Environment.NewLine, Activities.Select(a => $"{a.Time:O}\t{a.Category}"));
    public void DismissError() { Error = null; Raise(); }
    public void Fail(string message) { Error = message; Message = message; Log("error", message); Raise(); }
    public void RefreshVisuals() => Raise();
    public void RefreshForPresentation()
    {
        if (IsFixture) return;
        ExpireResults();
        if (!Busy) Reconcile(); // Never classify our own in-flight UAC/write as completed.
    }
    private void ExpireResults()
    {
        var now = DateTimeOffset.UtcNow; bool changed = false;
        foreach (var candidate in Domains.SelectMany(d => d.Candidates))
            if (candidate.Result is { Stale: false } result && result.Attempts.Any(a => now - a.Date > ProbeLimits.ResultLifetime))
            { result.Stale = true; changed = true; }
        if (changed) Raise();
    }
    private void EnsureProduction() { if (IsFixture) throw new InvalidOperationException("隔离视觉数据：网络与系统写入均禁用"); if (!storageReady) throw new InvalidOperationException("请先修复本地配置文件；原文件未覆盖"); }
    private void EnsureIdle(bool allowPending = false) { EnsureProduction(); if (Busy) throw new InvalidOperationException("当前任务正在进行"); if (!allowPending && HasPending) throw new InvalidOperationException("请点击核对查看此前系统变更，或确认恢复系统解析"); }
    private void SaveLocal() { if (storageReady && !IsFixture) localStore!.Save(local); }
    private void SaveDomains(List<DomainRecord> domains) { EnsureProduction(); var snapshot = new StoreSnapshot { Domains = ConfigurationStore.Validate(domains) }; store!.Save(snapshot); Domains = snapshot.Domains; }
    private void Log(string category, string message) { Activities.Add(new(DateTimeOffset.UtcNow, category, message)); if (Activities.Count > 500) Activities.RemoveRange(0, Activities.Count - 500); }
    private void Raise() { if (dispatcher.CheckAccess()) Changed?.Invoke(); else dispatcher.BeginInvoke(() => Changed?.Invoke()); }
    private void NetworkChanged(object? sender, EventArgs e) => dispatcher.BeginInvoke(() =>
    {
        generation++; previewProof = null; NetworkId = Guid.NewGuid(); witnesses.Clear(); detection?.Cancel();
        foreach (var candidate in Domains.SelectMany(d => d.Candidates)) if (candidate.Result is not null) candidate.Result.Stale = true;
        Message = "网络已变化，请重新检测"; Raise();
    });
    public void Dispose() { expiryTimer?.Stop(); if (!IsFixture) NetworkChange.NetworkAddressChanged -= NetworkChanged; detection?.Cancel(); }
}
