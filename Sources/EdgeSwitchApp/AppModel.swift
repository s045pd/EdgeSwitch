import SwiftUI
import AppKit
import Network
import ServiceManagement
import EdgeSwitchCore

struct PendingUITransaction: Identifiable {
    let id = UUID(); let preview: ChangePreview; let expectation:LocalConfigurationExpectation
    let domainsAfter: [DomainRecord]; let title: String; var unregisterAfter = false
}
struct ImportPreview: Identifiable { let id = UUID(); let domains: [DomainRecord] }
@MainActor final class AppModel: ObservableObject {
    @Published var snapshot = StoreSnapshot()
    @Published var selectedDomainID: UUID?
    @Published var selectedCandidateIDs = Set<UUID>()
    @Published var search = ""
    @Published var actual: ManagedState?
    @Published var systemAddresses: [String] = []
    @Published var systemProbe: ProbeAttempt?
    @Published var serviceStatus = "检查中"
    @Published var signingStatus = "检查中"
    @Published var message = "就绪"
    @Published var errorMessage: String?
    @Published var busy = true
    @Published var detecting = false
    @Published var progress = (done: 0,total: 0)
    @Published var discoverySelection:DiscoveryDNSSelection = .automatic
    @Published var routeSearchStates:[UUID:RouteSearchState] = [:]
    @Published var activeSearchDomainID:UUID?
    @Published var activities: [ActivityEntry] = []
    @Published var pendingTransaction: PendingUITransaction?
    @Published var menuTransaction: PendingUITransaction?
    @Published var menuActive = false
    @Published var pendingImport: ImportPreview?
    @Published var showAddDomain = false
    @Published var showAddIPs = false
    @Published var showEditDomain = false
    @Published var showSettings = false
    @Published var online = true
    private let store: DomainStore, helper: PrivilegedHelperClient, coordinator: OverrideCoordinator
    private let dns = DNSQueryService(), probe = ConnectivityProbe(), log = ActivityLog()
    private let discovery = CandidateDiscoveryService()
    private var networkID = UUID()
    private var activeDetectionID:UUID?
    private var systemNetworkObserver:SystemNetworkObserver?
    private var probeTask: Task<Void,Never>?, observers: [NSObjectProtocol] = []
    private let monitor = NWPathMonitor(), monitorQueue = DispatchQueue(label:"EdgeSwitch.network-observer")
    private var storageReady = true, initialized = false
    let testing: Bool
    init() {
        testing = CommandLine.arguments.contains("--ui-testing")
        let directory = testing ? FileManager.default.temporaryDirectory.appendingPathComponent("EdgeSwitchUITest-\(ProcessInfo.processInfo.processIdentifier)") : FileManager.default.urls(for:.applicationSupportDirectory,in:.userDomainMask)[0].appendingPathComponent("EdgeSwitch")
        do { store = try DomainStore(directory:directory) } catch { fatalError("无法创建本应用配置目录：\(error)") }
        helper = PrivilegedHelperClient(testing:testing); coordinator = OverrideCoordinator(helper:helper)
        if !testing, let saved = UserDefaults.standard.string(forKey:"discoveryDNSSelection"), let choice = DiscoveryDNSSelection(rawValue:saved) { discoverySelection = choice }
        monitor.pathUpdateHandler = { [weak self] path in
            Task { @MainActor in
                guard let self else { return }; self.online = path.status == .satisfied
                self.invalidateResults(reason:path.status == .satisfied ? "网络路径通知，旧检测结果已过期" : "当前离线，旧检测结果已过期")
            }
        }
        if !testing {
            monitor.start(queue:monitorQueue)
            systemNetworkObserver = SystemNetworkObserver { [weak self] in Task { @MainActor in self?.invalidateResults(reason:"系统地址、路由、DNS 或链路发生变化，旧结果已过期") } }
        }
        for name in [NSWorkspace.willSleepNotification,NSWorkspace.didWakeNotification] {
            observers.append(NSWorkspace.shared.notificationCenter.addObserver(forName:name,object:nil,queue:.main) { [weak self] _ in Task { @MainActor in self?.invalidateResults(reason:"休眠/唤醒后请重新检测") } })
        }
        observers.append(NotificationCenter.default.addObserver(forName:NSApplication.didBecomeActiveNotification,object:nil,queue:.main) { [weak self] _ in Task { @MainActor in guard let self, self.initialized else { return }; await self.reconcile() } })
        Task { await initialize() }
    }
    deinit { monitor.cancel(); observers.forEach { NotificationCenter.default.removeObserver($0); NSWorkspace.shared.notificationCenter.removeObserver($0) } }
    var domains: [DomainRecord] { snapshot.domains }
    var filteredDomains: [DomainRecord] { domains.filter { search.isEmpty || $0.hostname.localizedCaseInsensitiveContains(search) || $0.note.localizedCaseInsensitiveContains(search) } }
    var selectedDomain: DomainRecord? { domains.first { $0.id == selectedDomainID } }
    var selectedMapping: HostMapping? { guard let h = selectedDomain?.hostname else { return nil }; return actual?.mappings.first { $0.hostname == h } }
    var overrideCount: Int { actual?.mappings.count ?? 0 }
    var hasUncertainty: Bool { actual == nil || snapshot.pending != nil || !online }
    var recommended: Candidate? { guard let d = selectedDomain else { return nil }; return CandidateRanker.recommended(from:d.candidates,scheme:d.settings.scheme) }
    func availableRoutes(for domain:DomainRecord) -> [Candidate] {
        guard let state = routeSearchStates[domain.id], state.stage == .complete else { return [] }
        // An expert's arbitrary healthy manual/imported IP is NOT an automatic recommendation.
        // A manual ID can qualify only if THIS round independently discovers the same address.
        let witnessed = domain.candidates.filter {
            state.candidateIPs.contains($0.ip) && $0.result?.networkID == networkID
            && ($0.source == .dns || $0.source == .cdn || state.dnsIPs.contains($0.ip))
        }
        return CandidateRanker.ranked(from:witnessed,settings:domain.settings)
    }
    func prepareAutomaticRoute(_ candidate:Candidate? = nil,domainID:UUID,inMenu:Bool = false) {
        guard let domain = domains.first(where:{$0.id == domainID}), !busy else { return }
        let routes = availableRoutes(for:domain)
        guard let target = candidate ?? routes.first, routes.contains(where:{$0.id == target.id}) else { fail("没有当前自动发现且通过实测的线路，请重新寻找可用线路"); return }
        prepareApply(candidates:[target],domainID:domainID,inMenu:inMenu)
    }
    private func initialize() async {
        defer { initialized = true; busy = false }
        do {
            snapshot = try await store.load()
            if testing && DiscoveryTestFixtures.applied && snapshot.domains.isEmpty {
                snapshot = try DiscoveryTestFixtures.appliedSnapshot(); try await store.save(snapshot)
            }
            for i in snapshot.domains.indices { for j in snapshot.domains[i].candidates.indices { snapshot.domains[i].candidates[j].result?.stale = true } }
            selectedDomainID = snapshot.domains.first?.id
        }
        catch { storageReady = false; fail("本地配置读取失败，原文件保留且不会覆盖：\(error.localizedDescription)") }
        signingStatus = await Task.detached { (try? SigningPolicy.currentTeam(expectedIdentifier:HelperConstants.appIdentifier)).map { "Apple 团队 \($0)；本地开发构建未公证" } ?? "无可验证 Apple 团队签名：只读 / 检测" }.value
        await reconcileReserved()
    }
    func reconcile() async {
        guard initialized, !busy else { return }
        busy = true; defer { busy = false }
        await reconcileReserved()
    }
    private func reconcileReserved() async {
        serviceStatus = await helper.serviceDescription()
        do {
            let current = try await coordinator.readState()
            if let old = actual, old.digest != current.digest { await record("检测到系统 hosts 外部变化；仅更新显示，没有重写规则") }
            actual = current
            if errorMessage == nil, message.contains("Operation not permitted") { message = "已重新核对真实规则；此前注册错误为历史记录，当前状态：\(serviceStatus)" }
            if current.removalLease != nil { message = "服务移除保护已启用；新规则写入暂停。若此前取消注册失败，请由发起账号在设置中明确解除保护" }
            if let pending = snapshot.pending {
                // Store mutation can be recovered only with both durable helper receipt and live readback.
                if let receipt = try? await coordinator.requestStatus(pending.request.id), receipt.id == pending.request.id, receipt.readbackVerified {
                    let fresh = try await coordinator.readState(); actual = fresh
                    guard snapshot.pending?.request.id == pending.request.id, fresh.managedDigest == pending.afterManagedDigest else {
                        message = "待核对请求与新鲜系统状态不一致；保留本地 intent，不覆盖后续配置"; return
                    }
                    var next = snapshot; next.domains = pending.domainsAfter; next.pending = nil
                    next.undo = UndoRecord(before:pending.before,afterManagedDigest:fresh.managedDigest,requestID:pending.request.id)
                    try await persist(next); await record("已对账并恢复此前已提交事务的本地配置")
                } else { message = "有待核对变更 \(pending.request.id.uuidString.prefix(8))；请先检查真实规则，不会自动重试写入" }
            }
        } catch { actual = nil; fail(error.localizedDescription) }
    }
    private func persist(_ next:StoreSnapshot) async throws {
        guard storageReady else { throw EdgeSwitchError.io("本地配置处于只读保护，不能覆盖损坏文件") }
        var protected = next; let generation = networkID
        for i in protected.domains.indices { for j in protected.domains[i].candidates.indices { if protected.domains[i].candidates[j].result?.networkID != networkID { protected.domains[i].candidates[j].result?.stale = true } } }
        try await store.save(protected)
        if generation != networkID {
            for i in protected.domains.indices { for j in protected.domains[i].candidates.indices { protected.domains[i].candidates[j].result?.stale = true } }
            try await store.save(protected)
        }
        snapshot = protected
    }
    func record(_ text:String) async { await log.append(text); activities = await log.snapshot() }
    private func fail(_ text:String) { errorMessage = text; message = text; Task { await record("失败："+text) } }
    func clearError() { errorMessage = nil }
    private func reserveConfigurationMutation() throws {
        guard !busy, snapshot.pending == nil else { throw EdgeSwitchError.unavailable("请先完成当前任务或核对未完成请求；未修改本地配置") }
        busy = true
    }
    func select(_ id:UUID?) { selectedDomainID = id; selectedCandidateIDs = []; systemAddresses = []; systemProbe = nil }
    func addDomain(input:String,note:String,settingsOverride:ProbeSettings? = nil) async -> Bool {
        do {
            try reserveConfigurationMutation(); defer { busy = false }
            let n = try DomainValidator.parse(input); guard !domains.contains(where: { $0.hostname == n.hostname }) else { throw EdgeSwitchError.invalid("该精确主机名已存在") }
            var d = DomainRecord(hostname:n.hostname); d.note = note
            if let scheme = n.scheme { d.settings.scheme = ProbeScheme(rawValue:scheme)!; d.settings.mode = n.mode ?? .http; d.settings.port = n.port ?? (scheme == "https" ? 443 : 80); d.settings.path = n.path ?? "/" }
            else { d.settings.mode = .websocket }
            if let settingsOverride { d.settings = try settingsOverride.validated() }
            var next = snapshot; next.domains.append(d); try await persist(next); select(d.id); await record("添加域名 \(d.hostname)，尚未应用覆盖"); return true
        } catch { fail(error.localizedDescription); return false }
    }
    func addIPs(_ input:String,domainID:UUID) async -> Bool {
        do {
            try reserveConfigurationMutation(); defer { busy = false }
            guard let d = domains.first(where:{$0.id == domainID}) else { throw EdgeSwitchError.invalid("原候选表单的域名已不存在，请重新打开") }
            let ips = try IPValidator.batch(input); var next = snapshot; guard let i = next.domains.firstIndex(where: { $0.id == d.id }) else { return false }
            for ip in ips where !next.domains[i].candidates.contains(where: { $0.ip == ip }) { next.domains[i].candidates.append(Candidate(ip:ip)) }
            try await persist(next); await record("\(d.hostname) 添加 \(ips.count) 个输入 IP（规范化去重）"); return true
        } catch { fail(error.localizedDescription); return false }
    }
    func saveSettings(_ settings:ProbeSettings,domainID:UUID) async -> Bool {
        do {
            try reserveConfigurationMutation(); defer { busy = false }
            _ = try settings.validated(); var next = snapshot
            guard let i = next.domains.firstIndex(where: { $0.id == domainID }) else { throw EdgeSwitchError.invalid("原设置表单的域名已不存在，请重新打开") }
            next.domains[i].settings = settings
            for j in next.domains[i].candidates.indices { next.domains[i].candidates[j].result?.stale = true }
            try await persist(next)
            if selectedDomainID == domainID { systemProbe = nil }
            routeSearchStates[domainID]?.stage = .expired
            message = "检测设置已更新；旧结果已过期，请重新寻找可用线路"
            return true
        } catch { fail(error.localizedDescription); return false }
    }
    func editDomain(input:String,note:String,domainID:UUID) async -> Bool {
        do {
            try reserveConfigurationMutation(); defer { busy = false }
            guard let old = domains.first(where:{$0.id == domainID}) else { throw EdgeSwitchError.invalid("原编辑表单的域名已不存在，请重新打开") }
            let before = domains
            let n = try DomainValidator.parse(input); guard !domains.contains(where: { $0.id != old.id && $0.hostname == n.hostname }) else { throw EdgeSwitchError.invalid("新域名已存在") }
            var next = snapshot; let i = next.domains.firstIndex { $0.id == old.id }!; next.domains[i].hostname = n.hostname; next.domains[i].note = note
            if let scheme = n.scheme { next.domains[i].settings.scheme = ProbeScheme(rawValue:scheme)!; next.domains[i].settings.mode = n.mode ?? .http; next.domains[i].settings.port = n.port ?? (scheme == "https" ? 443 : 80); next.domains[i].settings.path = n.path ?? "/" }
            if n.hostname != old.hostname || next.domains[i].settings != old.settings { for j in next.domains[i].candidates.indices { next.domains[i].candidates[j].result = nil } }
            if n.hostname != old.hostname {
                let state = try await coordinator.readState(); actual = state
                var changes:[String:HostMapping?] = [old.hostname:Optional<HostMapping>.none]
                if let mapping = state.mappings.first(where:{ $0.hostname == old.hostname }) {
                    changes[n.hostname] = HostMapping(hostname:n.hostname,ipv4:mapping.ipv4,ipv6:mapping.ipv6)
                }
                let preview = try await coordinator.preview(changes:changes,expectedState:state)
                present(PendingUITransaction(preview:preview,expectation:LocalConfigurationExpectation(domains:before),domainsAfter:next.domains,title:"改名：同一事务撤销旧主机并写入新主机"),inMenu:false)
            } else {
                try await persist(next)
                if next.domains[i].settings != old.settings {
                    routeSearchStates[domainID]?.stage = .expired
                    if selectedDomainID == domainID { systemProbe = nil }
                    message = "检测设置已更新；旧结果已过期，请重新寻找可用线路"
                }
            }
            return true
        } catch { fail(error.localizedDescription); return false }
    }
    func queryDNS(resolver:DNSResolver) {
        guard !busy, snapshot.pending == nil, let domain = selectedDomain else { return }; busy = true
        Task { defer { busy = false }; do {
            let candidates:[Candidate]
            if testing { candidates = try await DiscoveryTestFixtures.discover(hostname:domain.hostname,selection:resolver == .google ? .google : .cloudflare,progress:{ _ in }).candidates.filter { $0.source == .dns } }
            else { candidates = try await dns.query(hostname:domain.hostname,resolver:resolver) }
            var next = snapshot; guard let i = next.domains.firstIndex(where: { $0.id == domain.id }) else { return }
            for c in candidates { if let j = next.domains[i].candidates.firstIndex(where: { $0.ip == c.ip }) { next.domains[i].candidates[j].dns = c.dns } else { next.domains[i].candidates.append(c) } }
            try await persist(next); message = "公开 DNS 查询完成：\(resolver.label)，不是本地解析或唯一原始 IP"; await record("\(domain.hostname) \(resolver.label) 返回 \(candidates.count) 个公网候选，未改系统 DNS")
        } catch { fail(error.localizedDescription) } }
    }
    func refreshSystemResolution() {
        guard !busy, let d = selectedDomain else { return }; busy = true
        Task { defer { busy = false }; do { let ips = testing ? ["8.8.8.8"] : try await dns.systemAddresses(hostname:d.hostname); if selectedDomainID == d.id { systemAddresses = ips }; await reconcileReserved() } catch { fail(error.localizedDescription) } }
    }
    func findAvailableRoutes(domainID:UUID? = nil) {
        guard !busy, snapshot.pending == nil, let domain = domains.first(where:{$0.id == (domainID ?? selectedDomainID)}) else { return }
        busy = true; detecting = true; clearError()
        let token = UUID(), selection = discoverySelection, generation = networkID
        let context = DetectionContext(domain:domain,networkID:generation)
        activeDetectionID = token; activeSearchDomainID = domain.id; progress = (0,0)
        routeSearchStates[domain.id] = RouteSearchState(source:selection.label)
        if !testing { UserDefaults.standard.set(selection.rawValue,forKey:"discoveryDNSSelection") }
        message = "自动寻找线路：公开 DNS 获取地址，再严格实测；不会写 hosts"
        probeTask = Task {
            defer { if activeDetectionID == token { busy = false; detecting = false; probeTask = nil; activeDetectionID = nil; activeSearchDomainID = nil } }
            do {
                let onPhase:@Sendable(DiscoveryPhase)->Void = { [weak self] phase in
                    Task { @MainActor in
                        guard let self, self.activeDetectionID == token,
                              let stage = self.routeSearchStates[domain.id]?.stage, stage == .dns || stage == .catalog else { return }
                        if phase == .dns && stage == .catalog { return } // late callbacks cannot regress a later phase
                        self.routeSearchStates[domain.id]?.stage = phase == .dns ? .dns : .catalog
                    }
                }
                let report:CandidateDiscoveryReport
                if testing { report = try await DiscoveryTestFixtures.discover(hostname:domain.hostname,selection:selection,progress:onPhase) }
                else { report = try await discovery.discover(hostname:domain.hostname,selection:selection,progress:onPhase) }
                try Task.checkCancellation()
                guard context.isCurrent(domain:domains.first(where:{$0.id == domain.id}),networkID:networkID) else { throw CancellationError() }
                guard !report.candidates.isEmpty else { throw EdgeSwitchError.unavailable("公开 DNS 没有返回公网候选，请检查域名或换一个查询 DNS；无需手填 IP") }
                var next = snapshot
                guard let index = next.domains.firstIndex(where:{$0.id == domain.id}) else { throw CancellationError() }
                next.domains[index] = try CandidateSetUpdater.replacingAutomatic(in:next.domains[index],with:report.candidates)
                routeSearchStates[domain.id]?.candidateIPs = Set(report.candidates.map(\.ip))
                routeSearchStates[domain.id]?.dnsIPs = Set(report.candidates.filter { $0.source == .dns }.map(\.ip))
                routeSearchStates[domain.id]?.warnings = report.warnings
                routeSearchStates[domain.id]?.cloudflareDetected = report.cloudflareDetected
                routeSearchStates[domain.id]?.stage = .probing
                try await persist(next)
                try Task.checkCancellation()
                let results = try await probeCandidates(hostname:domain.hostname,candidates:report.candidates,settings:domain.settings,networkID:generation) { [weak self] done,total in
                    Task { @MainActor in guard let self, self.activeDetectionID == token else { return }; self.progress = (done,total) }
                }
                try Task.checkCancellation()
                guard context.isCurrent(domain:domains.first(where:{$0.id == domain.id}),networkID:networkID) else { throw CancellationError() }
                next = snapshot
                guard let index = next.domains.firstIndex(where:{$0.id == domain.id}) else { throw CancellationError() }
                for j in next.domains[index].candidates.indices { if let result = results[next.domains[index].candidates[j].ip] { next.domains[index].candidates[j].result = result } }
                try await persist(next)
                try Task.checkCancellation()
                guard context.isCurrent(domain:domains.first(where:{$0.id == domain.id}),networkID:networkID) else { throw CancellationError() }
                let measured = report.candidates.map { candidate -> Candidate in
                    var candidate = candidate; candidate.result = results[candidate.ip]; return candidate
                }
                let failures = report.candidates.count - CandidateRanker.ranked(from:measured,settings:domain.settings).count
                routeSearchStates[domain.id]?.failedCandidateCount = failures
                routeSearchStates[domain.id]?.stage = .complete; routeSearchStates[domain.id]?.completedAt = Date()
                let current = domains.first(where:{$0.id == domain.id})!
                let count = availableRoutes(for:current).count
                message = count > 0 ? "找到 \(count) 条当前可用线路；\(failures) 个实测未通过。可以预览切换推荐，尚未改 hosts" : "本轮 \(report.candidates.count) 个候选，\(failures) 个实测未通过；没有当前可自动推荐的线路。请核对 WS 端口 / 路径或换查询 DNS；详情见高级区"
                await record("\(domain.hostname) 自动寻找：\(report.candidates.count) 个候选、\(count) 条可用、\(failures) 个实测未通过；未写 hosts")
            } catch is CancellationError {
                routeSearchStates[domain.id]?.stage = .cancelled
                message = "寻找已取消或网络发生变化；子进程已回收，请重新寻找"
                await record(message)
            } catch {
                routeSearchStates[domain.id]?.stage = .failed
                routeSearchStates[domain.id]?.warnings.append(error.localizedDescription)
                fail(error.localizedDescription)
            }
        }
    }
    private func probeCandidates(hostname:String,candidates:[Candidate],settings:ProbeSettings,networkID:UUID,progress:@escaping @Sendable(Int,Int)->Void) async throws -> [String:ProbeSummary] {
        if testing { return try await DiscoveryTestFixtures.probe(hostname:hostname,candidates:candidates,settings:settings,networkID:networkID,progress:progress) }
        return try await probe.probeAll(hostname:hostname,candidates:candidates,settings:settings,networkID:networkID,progress:progress)
    }
    func detect(selectedOnly:Bool = false, system:Bool = false,domainID:UUID? = nil) {
        guard !busy, snapshot.pending == nil, let d = domains.first(where:{$0.id == (domainID ?? selectedDomainID)}) else { return }
        let list = selectedOnly ? d.candidates.filter { selectedCandidateIDs.contains($0.id) } : d.candidates
        guard system || !list.isEmpty else { fail("请先添加或选择候选 IP"); return }
        busy = true; detecting = true; let generation = networkID, context = DetectionContext(domain:d,networkID:networkID), token = UUID(); activeDetectionID = token; progress = (0,system ? 1 : list.count * ProbeLimits.trials)
        probeTask = Task { defer { busy = false; detecting = false; probeTask = nil; activeDetectionID = nil }; do {
            if system {
                let resolution = testing ? ["8.8.8.8"] : try await dns.systemAddresses(hostname:d.hostname)
                let result = testing ? DiscoveryTestFixtures.attempt(ip:"8.8.8.8",settings:d.settings) : try await probe.probe(hostname:d.hostname,ip:nil,settings:d.settings)
                if selectedDomainID == d.id, context.isCurrent(domain:selectedDomain,networkID:networkID) { systemAddresses = resolution; systemProbe = result }; progress = (1,1); message = "系统访问核验：\(result.health.label)（不代表公开 DNS）"
            } else {
                let results = try await probeCandidates(hostname:d.hostname,candidates:list,settings:d.settings,networkID:generation) { [weak self] done,total in Task { @MainActor in guard let self, self.activeDetectionID == token else { return }; self.progress = (done,total) } }
                var next = snapshot; if let i = next.domains.firstIndex(where: { $0.id == d.id }) {
                    for j in next.domains[i].candidates.indices { if var r = results[next.domains[i].candidates[j].ip] { r.stale = !context.isCurrent(domain:next.domains[i],networkID:networkID); next.domains[i].candidates[j].result = r } }; try await persist(next)
                }; message = generation == networkID ? "分层检测完成；推荐仅供选择，未应用任何规则" : "网络已变化，本轮结果过期，请重新检测"
            }
            await record("\(d.hostname) 检测完成；真实 hosts 没有因候选检测被修改")
        } catch is CancellationError { message = "检测已取消，子进程已回收"; await record(message) } catch { fail(error.localizedDescription) } }
    }
    func cancelDetection() { probeTask?.cancel() }
    private func invalidateResults(reason:String) {
        networkID = UUID(); probeTask?.cancel(); systemProbe = nil
        for id in Array(routeSearchStates.keys) { routeSearchStates[id]?.stage = .expired }
        var next = snapshot; for i in next.domains.indices { for j in next.domains[i].candidates.indices { next.domains[i].candidates[j].result?.stale = true } }; snapshot = next
        // Staleness is deliberately in-memory here. Restart marks all loaded results stale.
        // Background events MUST NOT persist a captured full snapshot over pending transaction intent.
        if initialized { message = reason; Task { await record(reason) } }
    }
    func chooseRecommended() { if let c = recommended { selectedCandidateIDs = [c.id]; message = "已选择推荐，尚未应用。请查看预览后确认写入" } }
    func selectCandidate(_ candidate:Candidate,on:Bool) {
        guard !busy,let d = selectedDomain else { return }
        if on {
            let family = IPValidator.family(candidate.ip)
            selectedCandidateIDs.subtract(d.candidates.filter { IPValidator.family($0.ip) == family }.map(\.id))
            selectedCandidateIDs.insert(candidate.id)
        } else { selectedCandidateIDs.remove(candidate.id) }
    }
    func prepareApply(candidates:[Candidate]? = nil, domainID:UUID? = nil,inMenu:Bool = false) {
        guard !busy, let d = domains.first(where: { $0.id == (domainID ?? selectedDomainID) }) else { return }
        let chosen = candidates ?? d.candidates.filter { selectedCandidateIDs.contains($0.id) }
        let v4 = chosen.filter { IPValidator.family($0.ip) == 4 }, v6 = chosen.filter { IPValidator.family($0.ip) == 6 }
        guard !chosen.isEmpty, v4.count <= 1, v6.count <= 1 else { fail("每个域名只能选择一个 IPv4 和/或一个 IPv6；未选择的地址族旧规则将移除"); return }
        let m = HostMapping(hostname:d.hostname,ipv4:v4.first?.ip,ipv6:v6.first?.ip)
        let before = domains
        Task { await prepare(changes:[d.hostname:m],domainsBefore:before,domainsAfter:before,title:"\(candidates == nil ? "高级手工覆盖" : "切换线路")：\(d.hostname)",inMenu:inMenu) }
    }
    func prepareRestore(domainID:UUID? = nil,inMenu:Bool = false) {
        guard !busy, let d = domains.first(where: { $0.id == (domainID ?? selectedDomainID) }) else { return }
        let before = domains
        Task { await prepare(changes:[d.hostname:Optional<HostMapping>.none],domainsBefore:before,domainsAfter:before,title:"恢复系统解析：\(d.hostname)",inMenu:inMenu) }
    }
    func prepareDeleteDomain() {
        guard !busy, let d = selectedDomain else { return }; let before = domains, after = domains.filter { $0.id != d.id }
        Task { await prepare(changes:[d.hostname:Optional<HostMapping>.none],domainsBefore:before,domainsAfter:after,title:"删除域名：成功撤销覆盖后才删除本地记录") }
    }
    func prepareDeleteCandidates() {
        guard !busy, snapshot.pending == nil, let d = selectedDomain else { return }; let remove = d.candidates.filter { selectedCandidateIDs.contains($0.id) }
        guard !remove.isEmpty else { return }; let before = domains; var after = before; let i = after.firstIndex { $0.id == d.id }!
        after[i].candidates.removeAll { selectedCandidateIDs.contains($0.id) }; after[i].desiredIPv4 = nil; after[i].desiredIPv6 = nil
        busy = true
        Task { defer { busy = false }
            do {
                let state = try await coordinator.readState(); actual = state
                let m = state.mappings.first { $0.hostname == d.hostname }
                let v4 = remove.contains(where:{ $0.ip == m?.ipv4 }) ? nil : m?.ipv4
                let v6 = remove.contains(where:{ $0.ip == m?.ipv6 }) ? nil : m?.ipv6
                let mapping:HostMapping? = v4 == nil && v6 == nil ? nil : HostMapping(hostname:d.hostname,ipv4:v4,ipv6:v6)
                let preview = try await coordinator.preview(changes:[d.hostname:mapping],expectedState:state)
                present(PendingUITransaction(preview:preview,expectation:LocalConfigurationExpectation(domains:before),domainsAfter:after,title:"删除候选：先核对并撤销相应生效地址族，再删除记录"),inMenu:false)
            } catch { fail(error.localizedDescription) }
        }
    }
    private func prepare(changes:[String:HostMapping?],domainsBefore:[DomainRecord],domainsAfter:[DomainRecord],title:String,expectedState:ManagedState? = nil,inMenu:Bool = false) async {
        guard !busy, snapshot.pending == nil else { fail("请先完成当前任务或核对此前待确认的系统变更"); return }; busy = true; defer { busy = false }
        do { let expectation = LocalConfigurationExpectation(domains:domainsBefore); try expectation.validateCurrent(domains); let preview = try await coordinator.preview(changes:changes,expectedState:expectedState); present(PendingUITransaction(preview:preview,expectation:expectation,domainsAfter:domainsAfter,title:title),inMenu:inMenu) } catch { fail(error.localizedDescription) }
    }
    private func present(_ transaction:PendingUITransaction,inMenu:Bool) {
        if inMenu { pendingTransaction = nil; menuTransaction = transaction }
        else { menuTransaction = nil; pendingTransaction = transaction }
    }
    func prepareRestoreAll(uninstall:Bool = false,inMenu:Bool = false) {
        guard !busy, snapshot.pending == nil else { return }; let before = domains; busy = true
        Task { defer { busy = false }; do { let preview = try await coordinator.previewRestoreAll(); present(PendingUITransaction(preview:preview,expectation:LocalConfigurationExpectation(domains:before),domainsAfter:before,title:uninstall ? "恢复全部覆盖并移除辅助服务" : "恢复本应用全部覆盖",unregisterAfter:uninstall),inMenu:inMenu) } catch { fail(error.localizedDescription) } }
    }
    func prepareUndo() {
        guard !busy, snapshot.pending == nil, let undo = snapshot.undo else { return }; let before = domains; busy = true
        Task { defer { busy = false }; do { let p = try await coordinator.previewUndo(undo); present(PendingUITransaction(preview:p,expectation:LocalConfigurationExpectation(domains:before),domainsAfter:before,title:"撤销最近一次规则变更（保留区块外当前内容）"),inMenu:false) } catch { fail(error.localizedDescription) } }
    }
    func commit(_ transaction:PendingUITransaction) {
        guard !busy else { return }
        pendingTransaction = nil; menuTransaction = nil
        do { guard snapshot.pending == nil else { throw EdgeSwitchError.uncertain("请先核对原未完成请求；不会用新的确认覆盖原 intent") }; try transaction.expectation.validateCurrent(domains) }
        catch { fail(error.localizedDescription); return }
        busy = true
        systemAddresses = []; systemProbe = nil
        Task { defer { busy = false }; do {
            var afterDomains = transaction.domainsAfter
            for i in afterDomains.indices {
                let m = transaction.preview.after.first { $0.hostname == afterDomains[i].hostname }
                afterDomains[i].desiredIPv4 = m?.ipv4.flatMap { ip in afterDomains[i].candidates.contains(where: { $0.ip == ip }) ? ip : nil }
                afterDomains[i].desiredIPv6 = m?.ipv6.flatMap { ip in afterDomains[i].candidates.contains(where: { $0.ip == ip }) ? ip : nil }
            }
            let managedDigest = HostsDocument.digest(Data(HostsDocument.mappingText(transaction.preview.after).utf8))
            let beforeDomains = snapshot.domains
            let beforeRules = Dictionary(uniqueKeysWithValues:transaction.preview.before.mappings.map { ($0.hostname,$0) })
            let afterRules = Dictionary(uniqueKeysWithValues:transaction.preview.after.map { ($0.hostname,$0) })
            let affected = Set(beforeRules.keys).union(afterRules.keys).filter { beforeRules[$0] != afterRules[$0] }
            let verificationDomains = affected.sorted().map { h in afterDomains.first(where:{ $0.hostname == h }) ?? beforeDomains.first(where:{ $0.hostname == h }) ?? DomainRecord(hostname:h) }
            var next = snapshot
            if !transaction.preview.diff.isEmpty {
                next.pending = PendingConfiguration(request:transaction.preview.request,domainsAfter:afterDomains,before:transaction.preview.before.mappings,afterManagedDigest:managedDigest)
                try await persist(next) // Intent before XPC; local-only changes never create privileged pending intent.
            }
            let receipt:ChangeReceipt
            if transaction.preview.diff.isEmpty {
                let now = try await coordinator.readState(); guard now.digest == transaction.preview.before.digest else { throw EdgeSwitchError.versionConflict }
                receipt = ChangeReceipt(id:transaction.preview.request.id,state:now,written:false,readbackVerified:true)
            } else { receipt = try await coordinator.commit(transaction.preview) }
            let current = try await coordinator.readState(); actual = current
            guard receipt.readbackVerified, current.mappings == transaction.preview.after else { throw EdgeSwitchError.uncertain("规则提交后当前文件已变化，待核对；不宣称恢复/删除完成") }
            next.domains = afterDomains; next.pending = nil; if receipt.written { next.undo = UndoRecord(before:transaction.preview.before.mappings,afterManagedDigest:current.managedDigest,requestID:receipt.id) }
            try await persist(next)
            if !domains.contains(where: { $0.id == selectedDomainID }) { select(domains.first?.id) }
            await record("\(transaction.title)：\(receipt.written ? "规则已写入" : "规则无需变更")，当前文件回读已核对")
            if receipt.written {
                let cache = (try? await coordinator.refreshCaches()) ?? CacheRefreshResult(succeeded:false,detail:"缓存刷新调用失败，规则仍已写入")
                await record("缓存刷新：\(cache.succeeded ? "成功" : "失败/待核验")；\(cache.detail)")
                message = "规则已写入/回读 ✓；缓存\(cache.succeeded ? "刷新成功" : "待核验")。正在独立核对系统解析与访问…"
                for d in verificationDomains {
                    do {
                        let context = DetectionContext(domain:d,networkID:networkID)
                        let addresses = try await dns.systemAddresses(hostname:d.hostname)
                        let result = try await probe.probe(hostname:d.hostname,ip:nil,settings:d.settings)
                        guard context.isCurrent(domain:domains.first(where:{$0.id == d.id}) ?? d,networkID:networkID) else {
                            message = "规则已写入/回读；网络在后置核验期间变化，访问证据过期，请重新检测（没有回滚）"
                            await record(message); continue
                        }
                        if selectedDomainID == d.id { systemAddresses = addresses; systemProbe = result }
                        let mapping = current.mappings.first { $0.hostname == d.hostname }
                        let matching = mapping.map { Set($0.addresses).isSubset(of:Set(addresses)) } ?? true
                        message = "规则回读 ✓；缓存 \(cache.succeeded ? "✓" : "待核验")；\(d.hostname) 系统解析 \(matching ? "已读回" : "不一致/缓存待更新")；访问：\(result.health.label)"
                        await record(message)
                    } catch {
                        message = "规则已写入/回读 ✓；缓存\(cache.succeeded ? "已刷新" : "未刷新")；\(d.hostname) 系统解析或 HTTPS 核验失败：\(error.localizedDescription)（没有自动回滚）"
                        await record(message)
                    }
                }
            } else { message = "当前规则已核对；本地记录已更新。没有进行系统写入。" }
            if transaction.unregisterAfter { try await helper.unregister(); serviceStatus = await helper.serviceDescription(); await record("全部规则恢复并回读后，辅助服务已取消注册") }
        } catch {
            // Only the client's permission rejection is definite pre-dispatch. An XPC timeout
            // with live BEFORE rules is still ambiguous; explicit helper retirement is needed.
            if let state = try? await coordinator.readState() {
                actual = state
                if case EdgeSwitchError.permission = error, snapshot.pending?.request.id == transaction.preview.request.id, state.managedDigest == transaction.preview.before.managedDigest {
                    var next = snapshot; next.pending = nil; try? await persist(next)
                }
            }
            fail(error.localizedDescription)
        } }
    }
    func registerHelper() {
        guard !busy else { return }; busy = true
        Task { defer { busy = false }; do { try await helper.register(); serviceStatus = await helper.serviceDescription(); message = "注册请求已完成：\(serviceStatus)。需管理员在系统设置批准；不代表规则已经写入"; await record(message) } catch { serviceStatus = await helper.serviceDescription(); if serviceStatus.contains("等待管理员") { message = "注册记录已建立，等待管理员在系统设置批准；尚未写入任何规则"; await record(message) } else { fail("辅助服务注册未完成：\(error.localizedDescription)") } } }
    }
    func resolvePendingByRetirement() {
        guard !busy, let pending = snapshot.pending else { return }
        busy = true; pendingTransaction = nil; menuTransaction = nil
        Task { defer { busy = false }; do {
            let beforeDigest = HostsDocument.digest(Data(HostsDocument.mappingText(pending.before).utf8))
            let resolution = try await coordinator.retirePending(PendingRetirementRequest(request:pending.request,beforeManagedDigest:beforeDigest))
            guard snapshot.pending?.request.id == pending.request.id else { throw EdgeSwitchError.conflict("待核对请求已变化；不覆盖新的 intent") }
            actual = resolution.state
            if resolution.retired {
                var next = snapshot; next.pending = nil; try await persist(next)
                message = "已由辅助进程持久封锁原请求并放弃未提交 intent；未写入新规则，也没有回滚 hosts。可重新预览"
                await record(message)
            } else if let receipt = resolution.receipt, receipt.id == pending.request.id, receipt.readbackVerified {
                await reconcileReserved()
                if snapshot.pending != nil { throw EdgeSwitchError.uncertain("原请求已提交，但当前规则已变化；保留 intent，不自动回滚或丢弃本地配置") }
            } else { throw EdgeSwitchError.uncertain("原请求仍不确定；保留 intent 与证据，没有自动重试或回滚") }
        } catch { fail(error.localizedDescription) } }
    }
    func cancelRemovalProtection() {
        guard !busy else { return }; busy = true
        Task { defer { busy = false }; do { try await helper.cancelRemovalProtection(); await reconcileReserved(); await record("发起账号已明确解除未完成服务移除的写入保护") } catch { fail(error.localizedDescription) } }
    }
    func updateHelper() {
        guard !busy else { return }; busy = true
        Task { defer { busy = false }; do { try await helper.updateRegistration(); await reconcileReserved(); await record("辅助服务已按 unregister/register 更新；规则未恢复前不允许更新") } catch { fail(error.localizedDescription) } }
    }
    func openApprovalSettings() { SMAppService.openSystemSettingsLoginItems() }
    func exportConfig() {
        let panel = NSSavePanel(); panel.nameFieldStringValue = "EdgeSwitch-configuration.json"; panel.allowedContentTypes = [.json]
        panel.begin { [weak self] response in Task { @MainActor in guard let self,response == .OK,let url = panel.url else { return }; do { try DomainStore.exportConfiguration(self.domains).write(to:url,options:.atomic) } catch { self.fail(error.localizedDescription) } } }
    }
    func importConfig() {
        let panel = NSOpenPanel(); panel.allowedContentTypes = [.json]; panel.allowsMultipleSelection = false
        panel.begin { [weak self] response in Task { @MainActor in guard let self,response == .OK,let url = panel.url else { return }; do { self.pendingImport = ImportPreview(domains:try DomainStore.previewImport(Data(contentsOf:url))) } catch { self.fail(error.localizedDescription) } } }
    }
    func acceptImport(_ imported:[DomainRecord]) async {
        do { try reserveConfigurationMutation(); defer { busy = false }; var next = snapshot; for d in imported { guard !next.domains.contains(where: { $0.hostname == d.hostname }) else { throw EdgeSwitchError.conflict("导入主机 \(d.hostname) 已存在，请先处理重复项") }; next.domains.append(d) }; try await persist(next); pendingImport = nil; if selectedDomainID == nil { select(domains.first?.id) }; await record("配置已导入，仅添加本地记录，没有改 hosts") } catch { fail(error.localizedDescription) }
    }
    func exportDiagnostics() {
        let panel = NSSavePanel(); panel.nameFieldStringValue = "EdgeSwitch-redacted-diagnostics.txt"
        panel.begin { [weak self] response in Task { @MainActor in guard let self,response == .OK,let url = panel.url else { return }; do { try await self.log.redactedExport().write(to:url,options:.atomic) } catch { self.fail(error.localizedDescription) } } }
    }
}
extension ServiceHealth {
    var label:String { switch self { case .healthy:return "健康条件通过"; case .redirect:return "响应为重定向（未跟随）"; case .denied:return "可达但被拒绝"; case .rateLimited:return "可达但被限流"; case .originError:return "CF 回源/源站问题"; case .unexpectedStatus:return "已响应，健康条件未通过"; case .unreachable:return "访问失败"; case .cancelled:return "已取消" } }
}
extension LayerState {
    var symbol:String { switch self { case .passed:return "✓"; case .failed:return "失败"; case .unavailable:return "不可用"; case .notApplicable:return "无 TLS" } }
}
