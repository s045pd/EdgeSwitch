import Foundation
public protocol HostManaging: Sendable {
    func readState() async throws -> ManagedState
    func preview(_ request: ChangeRequest) async throws -> ChangePreview
    func apply(_ request: ChangeRequest) async throws -> ChangeReceipt
    func status(requestID: UUID) async throws -> ChangeReceipt?
    func retireUncommitted(_ retirement: PendingRetirementRequest) async throws -> PendingResolution
    func refreshCaches() async throws -> CacheRefreshResult
}
public extension HostManaging {
    func retireUncommitted(_ retirement: PendingRetirementRequest) async throws -> PendingResolution {
        throw EdgeSwitchError.unavailable("当前辅助服务不支持明确退役请求；保留未完成记录")
    }
}
extension HostsTransactionEngine: HostManaging {
    public func refreshCaches() async throws -> CacheRefreshResult { CacheRefreshResult(succeeded: false, detail: "隔离事务不操作系统缓存") }
}
public actor OverrideCoordinator {
    private let helper: any HostManaging
    public init(helper: any HostManaging) { self.helper = helper }
    public func readState() async throws -> ManagedState { try await helper.readState() }
    // Start from current SYSTEM state, never one user's incomplete domain store.
    public func preview(changes: [String: HostMapping?], expectedState:ManagedState? = nil) async throws -> ChangePreview {
        let state:ManagedState
        if let expectedState { state = expectedState } else { state = try await helper.readState() }; var rules = Dictionary(uniqueKeysWithValues: state.mappings.map { ($0.hostname,$0) })
        for (hostname, mapping) in changes { let h = try DomainValidator.hostname(hostname); if let m = mapping { guard m.hostname == h else { throw EdgeSwitchError.invalid("变更主机名不一致") }; rules[h] = try m.validated() } else { rules.removeValue(forKey: h) } }
        let request = ChangeRequest(expectedDigest: state.digest, mappings: rules.values.sorted { $0.hostname < $1.hostname })
        return try await helper.preview(request)
    }
    public func previewRestoreAll() async throws -> ChangePreview {
        let state = try await helper.readState(); return try await helper.preview(ChangeRequest(expectedDigest: state.digest, mappings: []))
    }
    public func previewUndo(_ undo: UndoRecord) async throws -> ChangePreview {
        let state = try await helper.readState()
        guard state.managedDigest == undo.afterManagedDigest else { throw EdgeSwitchError.conflict("管理规则在上次操作后已变化；撤销停止，避免删除其他账号或工具的新规则") }
        return try await helper.preview(ChangeRequest(expectedDigest: state.digest, mappings: undo.before))
    }
    public func commit(_ preview: ChangePreview) async throws -> ChangeReceipt {
        do { return try await helper.apply(preview.request) }
        catch {
            // A timeout/interruption is not proof of failure. Never blindly resubmit.
            if let receipt = try? await helper.status(requestID: preview.request.id) { return receipt }
            let state = try? await helper.readState()
            if state?.mappings == preview.after && state?.managedDigest != preview.before.managedDigest {
                throw EdgeSwitchError.uncertain("当前规则与目标相同，但原请求尚不能确认。请重新核对请求 \(preview.request.id.uuidString)；不会自动重复写入")
            }
            throw error
        }
    }
    public func refreshCaches() async throws -> CacheRefreshResult { try await helper.refreshCaches() }
    public func requestStatus(_ id: UUID) async throws -> ChangeReceipt? { try await helper.status(requestID: id) }
    public func retirePending(_ retirement: PendingRetirementRequest) async throws -> PendingResolution { try await helper.retireUncommitted(retirement) }
}
