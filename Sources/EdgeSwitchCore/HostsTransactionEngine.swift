import Foundation
import Darwin

public enum TransactionStage: Sendable { case beforeBackup, duringWrite, beforeFinalCheck, afterFinalCheck, immediatelyAfterSwap, archiveProtection, archiveSync, afterSwap, readback, beforeRetirementPersist, afterRetirementPersist }
public actor HostsTransactionEngine {
    private static let maximumRetiredRequests = 256
    private let directory: OwnedFD, stateDirectory: OwnedFD, backups: OwnedFD, journal: OwnedFD, lock: OwnedFD
    private let owner: uid_t; private let fault: (@Sendable (TransactionStage) throws -> Void)?
    private struct Intent: Codable {
        var request: ChangeRequest; var payloadDigest: String; var before: ManagedState; var after: ManagedState
        var originalInode: UInt64; var originalDevice: UInt64
        var receipt: ChangeReceipt?; var uncertain: String?; var retired: Bool? = nil; var createdAt: Date = Date()
    }
    // A test-only fixture root; never transported over XPC. System helper uses system() exclusively.
    public init(isolatedTestDirectory: URL, fault: (@Sendable (TransactionStage) throws -> Void)? = nil) throws {
        let root = isolatedTestDirectory.standardizedFileURL.path
        let tmp = FileManager.default.temporaryDirectory.standardizedFileURL.path
        guard root.hasPrefix(tmp + "/") || root.hasPrefix(tmp) && tmp.hasSuffix("/"), root != tmp else { throw EdgeSwitchError.invalid("隔离事务仅允许独立临时测试目录") }
        owner = getuid(); self.fault = fault
        directory = try SafeFileIO.directory(root, owner: getuid(), privateMode: true)
        stateDirectory = try SafeFileIO.childDirectory(directory.raw, name: "state", owner: getuid())
        backups = try SafeFileIO.childDirectory(stateDirectory.raw, name: "backups", owner: getuid())
        journal = try SafeFileIO.childDirectory(stateDirectory.raw, name: "requests", owner: getuid())
        lock = try Self.openLock(stateDirectory.raw, owner: getuid())
    }
    private init(systemDirectory: OwnedFD, parent: OwnedFD) throws {
        owner = 0; fault = nil; directory = systemDirectory
        stateDirectory = try SafeFileIO.childDirectory(parent.raw, name: "EdgeSwitch", owner: 0)
        backups = try SafeFileIO.childDirectory(stateDirectory.raw, name: "backups", owner: 0)
        journal = try SafeFileIO.childDirectory(stateDirectory.raw, name: "requests", owner: 0)
        lock = try Self.openLock(stateDirectory.raw, owner: 0)
    }
    public static func system() throws -> HostsTransactionEngine {
        guard geteuid() == 0 else { throw EdgeSwitchError.permission("仅受信权限辅助进程可以创建系统写事务") }
        let p = try SafeFileIO.directory("/private", owner: 0)
        let etc = try OwnedFD(openat(p.raw, "etc", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)); try SafeFileIO.checkDirectory(etc.raw, owner: 0)
        let library = try SafeFileIO.directory("/Library", owner: 0)
        let support = try OwnedFD(openat(library.raw, "Application Support", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)); try SafeFileIO.checkDirectory(support.raw, owner: 0)
        return try HostsTransactionEngine(systemDirectory: etc, parent: support)
    }
    private static func openLock(_ directory: Int32, owner: uid_t) throws -> OwnedFD {
        let fd = try OwnedFD(openat(directory, "transaction.lock", O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0o600))
        let s = try SafeFileIO.snapshot(fd: fd.raw, owner: owner, maxBytes: 32)
        guard (s.info.st_mode & 0o077) == 0 else { throw EdgeSwitchError.permission("稳定锁权限异常") }; return fd
    }
    private func withLock<T>(_ block: () throws -> T) throws -> T {
        let until = Date().addingTimeInterval(5)
        while flock(lock.raw, LOCK_EX | LOCK_NB) != 0 {
            guard errno == EWOULDBLOCK || errno == EAGAIN, Date() < until else { throw EdgeSwitchError.unavailable("辅助进程事务锁繁忙/异常，请稍后重新核对状态") }
            Thread.sleep(forTimeInterval: 0.02)
        }
        defer { flock(lock.raw, LOCK_UN) }; return try block()
    }
    private func directoryNames(_ fd: Int32) throws -> [String] {
        let opened = openat(fd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC)
        guard opened >= 0 else { throw EdgeSwitchError.io("请求日志目录无法枚举；停止接受新事务") }
        guard let d = fdopendir(opened) else { close(opened); throw EdgeSwitchError.io("请求日志目录无法读取；停止接受新事务") }; defer { closedir(d) }
        var result: [String] = []
        while true {
            errno = 0
            guard let e = readdir(d) else { guard errno == 0 else { throw EdgeSwitchError.io("请求日志目录读取中断；停止接受新事务") }; return result }
            let name = withUnsafePointer(to: &e.pointee.d_name) { $0.withMemoryRebound(to: CChar.self, capacity: 1024) { String(cString: $0) } }
            if !name.hasPrefix(".") { result.append(name) }
        }
    }
    private func journalIntents() throws -> [Intent] {
        try directoryNames(journal.raw).filter { $0.hasSuffix(".json") }.map { name in
            guard let id = UUID(uuidString: String(name.dropLast(5))), let intent = try load(id) else { throw EdgeSwitchError.invalid("辅助进程请求日志异常") }
            return intent
        }
    }
    private func checkAdmission() throws {
        let pending = try journalIntents().filter { $0.receipt == nil && $0.retired != true }
        guard pending.count < 8 else { throw EdgeSwitchError.unavailable("未完成/异常事务已达安全上限（8）；请先核对请求和受限备份，停止新写入以保留证据") }
        // Validate the complete journal before discarding anything. A malformed intent
        // must not lose its backup merely because pruning cannot decode its protection ID.
        prune()
    }
    private func recoverPrecommitStaging(_ intent: Intent) throws {
        let temp = ".edgeswitch-" + intent.request.id.uuidString; var st = stat()
        if fstatat(directory.raw,temp,&st,AT_SYMLINK_NOFOLLOW) != 0 { if errno == ENOENT { return }; throw EdgeSwitchError.io("预提交临时文件检查失败") }
        let staging = try SafeFileIO.snapshot(directory.raw,name:temp,owner:owner)
        guard HostsDocument.digest(staging.data) == intent.after.digest else { throw EdgeSwitchError.uncertain("预提交临时文件与持久日志不同，保留证据并停止重试") }
        guard unlinkat(directory.raw,temp,0) == 0, fsync(directory.raw) == 0 else { throw EdgeSwitchError.io("预提交临时文件回收失败") }
    }
    private func snapshot() throws -> FileSnapshot { try SafeFileIO.snapshot(directory.raw, name: "hosts", owner: owner) }
    private func currentState() throws -> ManagedState {
        var state = try HostsDocument(data: snapshot().data).state; state.removalLease = try readRemovalLease(); return state
    }
    public func readState() throws -> ManagedState { try withLock { try currentState() } }
    private func readRemovalLease() throws -> RemovalLease? {
        var info = stat()
        if fstatat(stateDirectory.raw,"removal-lease.json",&info,AT_SYMLINK_NOFOLLOW) != 0 { if errno == ENOENT { return nil }; throw EdgeSwitchError.io("服务移除保护状态读取失败") }
        return try JSONDecoder().decode(RemovalLease.self,from:SafeFileIO.snapshot(stateDirectory.raw,name:"removal-lease.json",owner:owner,maxBytes:1024).data)
    }
    public func beginServiceRemoval(token:UUID,callerUID:UInt32) throws -> ManagedState {
        try withLock {
            var state = try HostsDocument(data:snapshot().data).state
            guard state.mappings.isEmpty else { throw EdgeSwitchError.conflict("仍有本应用覆盖，不能移除服务") }
            let lease = RemovalLease(id:token,ownerUID:callerUID)
            if let old = try readRemovalLease(),old != lease { throw EdgeSwitchError.conflict("另一个客户端正在移除服务；新的规则写入已暂停") }
            try SafeFileIO.atomicPrivateWrite(JSONEncoder().encode(lease),directory:stateDirectory.raw,name:"removal-lease.json",owner:owner)
            state.removalLease = lease; return state
        }
    }
    public func cancelServiceRemoval(token:UUID,callerUID:UInt32) throws -> ManagedState {
        try withLock {
            if let lease = try readRemovalLease() {
                guard lease.id == token,lease.ownerUID == callerUID else { throw EdgeSwitchError.permission("不能取消其他账号的服务移除保护") }
                guard unlinkat(stateDirectory.raw,"removal-lease.json",0) == 0,fsync(stateDirectory.raw) == 0 else { throw EdgeSwitchError.io("服务移除保护解除失败") }
            }
            return try HostsDocument(data:snapshot().data).state
        }
    }
    public func preview(_ request: ChangeRequest) throws -> ChangePreview {
        try withLock { _ = try validate(request); return try HostsDocument(data: snapshot().data).preview(request) }
    }
    private func validate(_ request: ChangeRequest) throws -> Data {
        guard request.version == 1, request.expectedDigest.count == 64, request.expectedDigest.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }) else { throw EdgeSwitchError.invalid("事务版本或摘要无效") }
        _ = try HostsDocument.validateMappings(request.mappings)
        let e = JSONEncoder(); e.outputFormatting = [.sortedKeys]; let bytes = try e.encode(request)
        guard bytes.count <= 65_536 else { throw EdgeSwitchError.invalid("请求超过上限") }; return bytes
    }
    private func save(_ intent: Intent) throws {
        let data = try JSONEncoder().encode(intent)
        guard data.count <= 524_288 else { throw EdgeSwitchError.invalid("请求日志超过安全上限") }
        try SafeFileIO.atomicPrivateWrite(data, directory: journal.raw, name: intent.request.id.uuidString + ".json", owner: owner)
    }
    private func load(_ id: UUID) throws -> Intent? {
        let name = id.uuidString + ".json"; var s = stat()
        if fstatat(journal.raw, name, &s, AT_SYMLINK_NOFOLLOW) != 0 { if errno == ENOENT { return nil }; throw EdgeSwitchError.io("请求状态读取失败") }
        let intent = try JSONDecoder().decode(Intent.self, from: SafeFileIO.snapshot(journal.raw, name: name, owner: owner, maxBytes: 524_288).data)
        guard intent.request.id == id, intent.payloadDigest == HostsDocument.digest(try validate(intent.request)),
              HelperWire.isDigest(intent.before.digest), HelperWire.isDigest(intent.before.managedDigest),
              HelperWire.isDigest(intent.after.digest), HelperWire.isDigest(intent.after.managedDigest),
              intent.retired != true || intent.receipt == nil && intent.uncertain == nil else { throw EdgeSwitchError.invalid("请求日志 UUID、payload、摘要或退役状态不一致；已保留日志并停止操作") }
        return intent
    }
    private func reconcile(_ intent: Intent) throws -> ChangeReceipt? {
        if intent.retired == true { return nil }
        if let receipt = intent.receipt { return receipt }
        if let warning = intent.uncertain { throw EdgeSwitchError.uncertain(warning) }
        let current = try HostsDocument(data: snapshot().data).state
        if current.managedDigest == intent.after.managedDigest && current.managedDigest != intent.before.managedDigest {
            try verifyDisplacedForRecovery(intent)
            let receipt = ChangeReceipt(id: intent.request.id, state: current, written: true, readbackVerified: true, warning: "根据持久请求日志与当前规则核对：此前事务已提交；外部内容仍以当前文件为准")
            var done = intent; done.receipt = receipt; try save(done); return receipt
        }
        if current.digest == intent.before.digest {
            try rejectPriorSwapEvidence(intent)
            try recoverPrecommitStaging(intent); return nil
        }
        throw EdgeSwitchError.uncertain("此前请求状态不明且 hosts 已变化，停止重试；请重新读取核对，不会覆盖旧备份")
    }
    private func verifyDisplacedForRecovery(_ intent: Intent) throws {
        let name = "displaced-\(intent.request.id.uuidString).hosts", temp = ".edgeswitch-" + intent.request.id.uuidString
        var info = stat(); let archived = fstatat(backups.raw, name, &info, AT_SYMLINK_NOFOLLOW) == 0
        let displaced: FileSnapshot
        do { displaced = try SafeFileIO.snapshot(archived ? backups.raw : directory.raw, name: archived ? name : temp, owner: owner) }
        catch { throw EdgeSwitchError.uncertain("此前原子交换的原文件无法验证；拒绝根据相同映射宣称成功，保留请求与备份待人工核对") }
        guard HostsDocument.digest(displaced.data) == intent.before.digest, UInt64(displaced.info.st_ino) == intent.originalInode, UInt64(displaced.info.st_dev) == intent.originalDevice else {
            throw EdgeSwitchError.uncertain("重启核对发现最后窗口的外部编辑；被置换内容仍保留，不能宣称提交完整成功")
        }
        if !archived {
            guard renameat(directory.raw,temp,backups.raw,name) == 0 else { throw EdgeSwitchError.uncertain("恢复请求时无法归档被置换原文件") }
            let fd = try OwnedFD(openat(backups.raw,name,O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)); guard fchmod(fd.raw,0o600) == 0, fsync(backups.raw) == 0, fsync(directory.raw) == 0 else { throw EdgeSwitchError.uncertain("恢复请求归档同步失败") }
        }
    }
    public func status(requestID: UUID) throws -> ChangeReceipt? { try withLock { guard let intent = try load(requestID) else { return nil }; return try reconcile(intent) } }
    public func retireUncommitted(_ retirement: PendingRetirementRequest) async throws -> PendingResolution {
        // No suspension inside this stable lock: all clients and queued apply calls observe
        // either the original committed receipt or a fully persisted retired tombstone.
        try withLock {
            let payload = try validate(retirement.request)
            guard HelperWire.isDigest(retirement.beforeManagedDigest),
                  try JSONEncoder().encode(retirement).count <= HelperConstants.maximumRequestBytes else { throw EdgeSwitchError.invalid("退役请求摘要或长度无效") }
            let payloadDigest = HostsDocument.digest(payload)
            let existing = try load(retirement.request.id)
            if let existing {
                guard existing.payloadDigest == payloadDigest, existing.before.managedDigest == retirement.beforeManagedDigest else { throw EdgeSwitchError.invalid("同一请求 ID 不允许用于不同 payload 或历史管理摘要") }
                if existing.retired == true { return PendingResolution(state: try currentState(), retired: true) }
                if let receipt = existing.receipt { return PendingResolution(state: try currentState(), retired: false, receipt: receipt) }
                if let warning = existing.uncertain { throw EdgeSwitchError.uncertain(warning) }
                let current = try currentState()
                if current.digest == existing.before.digest {
                    try rejectPriorSwapEvidence(existing)
                }
                // This retains the conservative full-before rule for an actual helper intent.
                // Genuine post-swap recovery may persist a receipt, but never rolls hosts back.
                if let receipt = try reconcile(existing) { return PendingResolution(state: try currentState(), retired: false, receipt: receipt) }
                let verified = try currentState()
                guard verified.digest == existing.before.digest, verified.managedDigest == retirement.beforeManagedDigest else { throw EdgeSwitchError.uncertain("原请求未能确认提交，但 hosts 已变化；保留 intent，不进行退役") }
                try rejectPriorSwapEvidence(existing)
            }
            let source = try snapshot(), state = try HostsDocument(data: source.data).state
            guard state.managedDigest == retirement.beforeManagedDigest else { throw EdgeSwitchError.conflict("当前管理规则已变化；无法确认原请求未提交，未退役") }
            if let existing, state.digest != existing.before.digest { throw EdgeSwitchError.uncertain("已有请求的完整 before 文件已变化；未退役") }
            let retiredCount = try journalIntents().filter { $0.retired == true }.count
            guard retiredCount < Self.maximumRetiredRequests else { throw EdgeSwitchError.unavailable("退役请求已达固定安全上限（256）；停止新退役，保留所有已封锁 UUID，不自动修剪") }
            var tombstone = existing ?? Intent(request: retirement.request, payloadDigest: payloadDigest,
                before: state, after: state, originalInode: UInt64(source.info.st_ino), originalDevice: UInt64(source.info.st_dev))
            tombstone.retired = true
            try fault?(.beforeRetirementPersist)
            try save(tombstone) // fsync + atomic private replacement + directory fsync, before ack.
            do { try fault?(.afterRetirementPersist) }
            catch { throw EdgeSwitchError.uncertain("退役日志已经持久保存，但回复未完成；请用原 UUID 查询明确退役，不重新提交 apply") }
            return PendingResolution(state: try currentState(), retired: true)
        }
    }
    private func rejectPriorSwapEvidence(_ intent: Intent) throws {
        let archive = "displaced-\(intent.request.id.uuidString).hosts", temp = ".edgeswitch-" + intent.request.id.uuidString
        var info = stat()
        if fstatat(backups.raw, archive, &info, AT_SYMLINK_NOFOLLOW) == 0 {
            throw EdgeSwitchError.uncertain("存在原子交换的 displaced 证据；即使 hosts 已被恢复为 before，也不能将原请求当作未提交、重试或退役")
        }
        guard errno == ENOENT else { throw EdgeSwitchError.io("交换证据检查失败；未退役") }
        if fstatat(directory.raw, temp, &info, AT_SYMLINK_NOFOLLOW) != 0 {
            guard errno == ENOENT else { throw EdgeSwitchError.io("临时交换证据检查失败；未退役") }; return
        }
        let staging = try SafeFileIO.snapshot(directory.raw, name: temp, owner: owner)
        guard !(UInt64(staging.info.st_ino) == intent.originalInode && UInt64(staging.info.st_dev) == intent.originalDevice),
              HostsDocument.digest(staging.data) != intent.before.digest else { throw EdgeSwitchError.uncertain("临时文件保留了被交换的原文件证据；不能根据 before 内容相等重试或退役原请求") }
    }
    public func apply(_ request: ChangeRequest) throws -> ChangeReceipt {
        try withLock {
            guard try readRemovalLease() == nil else { throw EdgeSwitchError.permission("辅助服务正在移除，已暂停所有新规则写入；移除失败可由发起账号明确解除保护") }
            let payload = try validate(request), payloadDigest = HostsDocument.digest(payload)
            if let existing = try load(request.id) {
                guard existing.payloadDigest == payloadDigest else { throw EdgeSwitchError.invalid("同一请求 ID 不允许用于不同变更") }
                guard existing.retired != true else { throw EdgeSwitchError.conflict("原请求 ID 已明确退役；拒绝晚到 apply。若要新变更，必须重新读取、预览并使用新 UUID") }
                if let receipt = try reconcile(existing) { return receipt }
            } else { try checkAdmission() }
            let sourceFD = try OwnedFD(openat(directory.raw, "hosts", O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK))
            let old = try SafeFileIO.snapshot(fd: sourceFD.raw, owner: owner)
            let doc = try HostsDocument(data: old.data); _ = try doc.preview(request)
            let bytes = try doc.replacing(with: request.mappings); let after = try HostsDocument(data: bytes).state
            var intent = Intent(request: request, payloadDigest: payloadDigest, before: doc.state, after: after, originalInode: UInt64(old.info.st_ino), originalDevice: UInt64(old.info.st_dev))
            if bytes == old.data {
                let receipt = ChangeReceipt(id: request.id, state: doc.state, written: false, readbackVerified: true)
                intent.receipt = receipt; try save(intent); prune(); return receipt
            }
            try fault?(.beforeBackup)
            try SafeFileIO.atomicPrivateWrite(old.data, directory: backups.raw, name: "before-\(request.id.uuidString).hosts", owner: owner)
            try save(intent) // Durable intent BEFORE the system replacement.
            let temp = ".edgeswitch-" + request.id.uuidString
            let tempFD = try OwnedFD(openat(directory.raw, temp, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600))
            var swapped = false
            defer { if !swapped { unlinkat(directory.raw, temp, 0) } }
            try fault?(.duringWrite)
            try SafeFileIO.writeAll(bytes, fd: tempFD.raw)
            // Copy all metadata (POSIX owner/mode, ACL, xattrs), not file contents.
            guard fcopyfile(sourceFD.raw, tempFD.raw, nil, copyfile_flags_t(COPYFILE_METADATA)) == 0, fsync(tempFD.raw) == 0 else { throw EdgeSwitchError.io("无法保留 hosts 元数据或同步临时文件") }
            try fault?(.beforeFinalCheck)
            let latest = try snapshot()
            guard latest.info.st_ino == old.info.st_ino, latest.info.st_dev == old.info.st_dev, latest.data == old.data else { throw EdgeSwitchError.versionConflict }
            try fault?(.afterFinalCheck)
            // Atomic exchange retains displaced file for late, non-cooperating-editor race detection.
            guard renameatx_np(directory.raw, temp, directory.raw, "hosts", UInt32(RENAME_SWAP)) == 0 else { throw EdgeSwitchError.io("hosts 原子交换失败（errno \(errno)）") }
            swapped = true
            do {
                try fault?(.immediatelyAfterSwap)
                let displaced = try SafeFileIO.snapshot(directory.raw, name: temp, owner: owner)
                let archiveName = "displaced-\(request.id.uuidString).hosts"
                guard renameat(directory.raw, temp, backups.raw, archiveName) == 0 else { throw EdgeSwitchError.io("无法归档原文件；旧内容仍保留在受信 hosts 目录的 \(temp)") }
                let archiveFD = try OwnedFD(openat(backups.raw, archiveName, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK))
                try fault?(.archiveProtection)
                guard fchmod(archiveFD.raw, 0o600) == 0 else { throw EdgeSwitchError.io("被置换备份权限保护失败") }
                try fault?(.archiveSync)
                guard fsync(backups.raw) == 0, fsync(directory.raw) == 0 else { throw EdgeSwitchError.io("hosts/备份目录同步失败") }
                guard displaced.data == old.data, displaced.info.st_ino == old.info.st_ino else {
                    let warning = "原子交换最后窗口检测到外部改动；被置换内容已保留在受限备份。规则可能已写入，必须人工核对；没有自动回滚或宣称成功"
                    intent.uncertain = warning; try save(intent); throw EdgeSwitchError.uncertain(warning)
                }
                try fault?(.afterSwap)
                try fault?(.readback)
                let readback = try snapshot()
                guard readback.data == bytes else { throw EdgeSwitchError.io("写入后回读不同；可能有外部修改") }
                let receipt = ChangeReceipt(id: request.id, state: try HostsDocument(data: readback.data).state, written: true, readbackVerified: true)
                intent.receipt = receipt; try save(intent); prune(); return receipt
            } catch {
                if case EdgeSwitchError.uncertain = error { throw error }
                throw EdgeSwitchError.uncertain("规则可能已经写入，后续归档/同步/回读失败：\(error.localizedDescription)。请查询原请求状态；不自动重试或整文件回滚")
            }
        }
    }
    private func prune() {
        func names(_ fd: Int32) -> [String] {
            guard let d = fdopendir(openat(fd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC)) else { return [] }; defer { closedir(d) }
            var result: [String] = []
            while let e = readdir(d) { let name = withUnsafePointer(to: &e.pointee.d_name) { $0.withMemoryRebound(to: CChar.self, capacity: 1024) { String(cString: $0) } }; if !name.hasPrefix(".") { result.append(name) } }
            return result
        }
        let backupNames = names(backups.raw).filter { $0.hasSuffix(".hosts") }.sorted { a,b in
            var x = stat(), y = stat(); _ = fstatat(backups.raw,a,&x,AT_SYMLINK_NOFOLLOW); _ = fstatat(backups.raw,b,&y,AT_SYMLINK_NOFOLLOW); return x.st_mtimespec.tv_sec > y.st_mtimespec.tv_sec
        }
        let protectedIDs = names(journal.raw).compactMap { name -> String? in guard name.hasSuffix(".json"), let id = UUID(uuidString:String(name.dropLast(5))), let i = try? load(id), i.receipt == nil, i.retired != true else { return nil }; return id.uuidString }
        for name in backupNames.dropFirst(20) where !protectedIDs.contains(where: { name.contains($0) }) { unlinkat(backups.raw,name,0) }
        let committed = names(journal.raw).compactMap { name -> Intent? in guard name.hasSuffix(".json"), let id = UUID(uuidString:String(name.dropLast(5))), let i = try? load(id), i.receipt != nil, i.retired != true else { return nil }; return i }.sorted { $0.createdAt > $1.createdAt }
        for item in committed.dropFirst(100) { unlinkat(journal.raw,item.request.id.uuidString + ".json",0) }
    }
}
