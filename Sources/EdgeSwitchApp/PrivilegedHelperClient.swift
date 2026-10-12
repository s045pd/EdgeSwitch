import Foundation
import ServiceManagement
import EdgeSwitchCore

final class ReplyGate: @unchecked Sendable {
    private let lock = NSLock(); private var finished = false
    private var continuation: CheckedContinuation<Data,Error>?
    init(_ continuation: CheckedContinuation<Data,Error>) { self.continuation = continuation }
    @discardableResult func finish(_ result: Result<Data,Error>) -> Bool {
        lock.lock(); guard !finished else { lock.unlock(); return false }; finished = true; let c = continuation; continuation = nil; lock.unlock(); c?.resume(with:result); return true
    }
}
actor PrivilegedHelperClient: HostManaging {
    private let service = SMAppService.daemon(plistName:HelperConstants.plistName)
    private let testing: Bool
    init(testing: Bool = false) { self.testing = testing }
    func serviceDescription() -> String {
        if testing { return "UI 测试：真实系统写入禁用" }
        switch service.status { case .enabled:return "已批准 / 可连接"; case .notRegistered:return "未注册（检测与只读可用）"; case .requiresApproval:return "等待管理员在系统设置批准"; case .notFound:return "辅助服务未找到"; @unknown default:return "辅助服务状态未知" }
    }
    func register() throws {
        guard !testing else { throw EdgeSwitchError.permission("UI 测试不注册真实辅助服务") }
        _ = try SigningPolicy.currentTeam(expectedIdentifier:HelperConstants.appIdentifier)
        if service.status == .enabled { return }; if service.status == .requiresApproval { throw EdgeSwitchError.permission("服务已注册，请在系统设置 → 通用 → 登录项与扩展批准；不会重复注册") }
        try service.register()
    }
    func unregister() async throws {
        guard !testing else { throw EdgeSwitchError.permission("UI 测试不取消注册真实辅助服务") }
        let token = UUID()
        let _: ManagedState = try await request { $0.canUnregister(token.uuidString,reply:$1) }
        // Restore and readback must have finished before SMAppService terminates the daemon.
        do { try await service.unregister() } catch { let _:ManagedState? = try? await request { $0.cancelServiceRemoval(token.uuidString,reply:$1) }; throw error }
        guard (try SystemHostsReader.read()).mappings.isEmpty else { throw EdgeSwitchError.uncertain("服务已取消注册但规则发生外部变化，不能宣称恢复全部完成") }
    }
    func cancelRemovalProtection() async throws {
        let state = try await readState(); guard let lease = state.removalLease else { return }
        let _:ManagedState = try await request { $0.cancelServiceRemoval(lease.id.uuidString,reply:$1) }
    }
    func updateRegistration() async throws {
        guard !testing else { throw EdgeSwitchError.permission("UI 测试不更新或取消注册真实辅助服务") }
        let state = try await readState(); guard state.mappings.isEmpty else { throw EdgeSwitchError.conflict("更新辅助服务前请恢复全部本应用覆盖") }
        if service.status != .notRegistered && service.status != .notFound { try await unregister() }
        try register()
        if service.status == .enabled { try await cancelRemovalProtection() }
    }
    func readState() async throws -> ManagedState {
        if testing && DiscoveryTestFixtures.applied { return try DiscoveryTestFixtures.appliedDocument().state }
        if testing || service.status != .enabled { return try SystemHostsReader.read() }
        return try await request { $0.readManagedState(reply:$1) }
    }
    func preview(_ request:ChangeRequest) async throws -> ChangePreview {
        if testing || service.status != .enabled {
            // Real-file dry-run is available without installing or authorizing anything.
            let data = testing && DiscoveryTestFixtures.applied ? try DiscoveryTestFixtures.appliedDocument() : try Self.readOnlyDocument()
            guard data.state.digest == request.expectedDigest else { throw EdgeSwitchError.versionConflict }
            return try data.preview(request)
        }
        let data = try JSONEncoder().encode(request); _ = try HelperWire.decodeRequest(data)
        return try await self.request { $0.previewMappings(data,reply:$1) }
    }
    private static func readOnlyDocument() throws -> HostsDocument { try SystemHostsReader.document() }
    func apply(_ request:ChangeRequest) async throws -> ChangeReceipt {
        guard !testing, service.status == .enabled else { throw EdgeSwitchError.permission("尚未获得已批准的辅助服务；规则没有写入。请注册并在系统设置批准（生产分发另需公证）") }
        let data = try JSONEncoder().encode(request); _ = try HelperWire.decodeRequest(data)
        return try await self.request { $0.applyMappings(data,reply:$1) }
    }
    func status(requestID:UUID) async throws -> ChangeReceipt? {
        guard !testing, service.status == .enabled else { throw EdgeSwitchError.unavailable("辅助服务不可用；请求状态待核对") }
        let response: RequestLookup = try await request { $0.lookupRequest(requestID.uuidString,reply:$1) }; return response.receipt
    }
    func retireUncommitted(_ retirement:PendingRetirementRequest) async throws -> PendingResolution {
        guard !testing, service.status == .enabled else { throw EdgeSwitchError.permission("辅助服务不可用，不能安全封锁迟到请求；先注册/批准并重新核对，未清除 intent") }
        let data = try JSONEncoder().encode(retirement)
        _ = try HelperWire.decodeRetirementRequest(data)
        return try await request { $0.retireUncommitted(data,reply:$1) }
    }
    func refreshCaches() async throws -> CacheRefreshResult { try await request { $0.refreshDNSCaches(reply:$1) } }
    private func request<T:Decodable>(_ invoke:@escaping (EdgeSwitchHelperProtocol,@escaping (Data?,String?)->Void)->Void) async throws -> T {
        guard !testing, service.status == .enabled else { throw EdgeSwitchError.permission("辅助服务未批准或不可用") }
        let team = try SigningPolicy.currentTeam(expectedIdentifier:HelperConstants.appIdentifier)
        let requirement = try SigningPolicy.requirement(identifier:HelperConstants.helperIdentifier,team:team)
        let data:Data = try await withCheckedThrowingContinuation { continuation in
            let gate = ReplyGate(continuation)
            let connection = NSXPCConnection(machServiceName:HelperConstants.helperIdentifier,options:.privileged)
            connection.remoteObjectInterface = NSXPCInterface(with:EdgeSwitchHelperProtocol.self)
            connection.setCodeSigningRequirement(requirement) // Apple validates actual peer identity, not PID/path.
            connection.invalidationHandler = { gate.finish(.failure(EdgeSwitchError.unavailable("XPC 连接已失效；变更结果须核对"))) }
            connection.interruptionHandler = { if gate.finish(.failure(EdgeSwitchError.uncertain("XPC 中断；请求可能已提交，请核对状态"))) { connection.invalidate() } }
            connection.resume()
            let proxy = connection.remoteObjectProxyWithErrorHandler { e in if gate.finish(.failure(e)) { connection.invalidate() } } as? EdgeSwitchHelperProtocol
            guard let proxy else { gate.finish(.failure(EdgeSwitchError.unavailable("XPC 接口无效"))); connection.invalidate(); return }
            invoke(proxy) { data,error in
                if let error { gate.finish(.failure(EdgeSwitchError.unavailable(error))) }
                else if let data, data.count <= HelperConstants.maximumReplyBytes { gate.finish(.success(data)) }
                else { gate.finish(.failure(EdgeSwitchError.invalid("XPC 回应无效/超限"))) }
                connection.invalidate()
            }
            DispatchQueue.global().asyncAfter(deadline:.now()+15) {
                if gate.finish(.failure(EdgeSwitchError.uncertain("XPC 请求超时；不能认定写入失败，将先核对原请求"))) { connection.invalidate() }
            }
        }
        return try JSONDecoder().decode(T.self,from:data)
    }
}
