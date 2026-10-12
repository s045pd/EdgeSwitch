import Foundation
import Darwin

/// Internal only: privileged interfaces must never expose this general process runner.
internal struct ProcessCommand: Sendable {
    var executable: String; var arguments: [String]
    static let restrictedEnvironment = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "HOME": "/var/empty", "LC_ALL": "C", "LANG": "C"]
    var environment: [String: String] = restrictedEnvironment
}
internal struct ProcessResult: Sendable {
    var exitCode: Int32; var stdout: Data; var stderr: Data
    var timedOut = false; var stdoutTruncated = false; var stderrTruncated = false; var processID: Int32 = 0
}
internal struct BoundedProcess: Sendable {
    func run(_ command: ProcessCommand, stdoutLimit: Int, stderrLimit: Int, deadline: Double) async throws -> ProcessResult {
        guard command.executable.hasPrefix("/"), stdoutLimit > 0, stderrLimit > 0,
              stdoutLimit <= 1_048_576, stderrLimit <= 1_048_576,
              deadline.isFinite, deadline > 0, deadline <= 60 else {
            throw EdgeSwitchError.invalid("进程边界参数无效")
        }
        let operation = ProcessExecution(command: command, stdoutLimit: stdoutLimit, stderrLimit: stderrLimit, deadline: deadline)
        return try await withTaskCancellationHandler {
            try Task.checkCancellation()
            return try await withCheckedThrowingContinuation { operation.start($0) }
        } onCancel: { operation.cancel() }
    }
}

public enum DNSCacheCommands {
    internal static let commands = [ProcessCommand(executable: "/usr/bin/dscacheutil", arguments: ["-flushcache"]),
        ProcessCommand(executable: "/usr/bin/killall", arguments: ["-HUP", "mDNSResponder"])]
    /// Only these two constant cache operations are available to the authenticated helper.
    /// No user-controlled executable, arguments, environment or path crosses this boundary.
    public static func run() async -> CacheRefreshResult {
        guard geteuid() == 0 else { return CacheRefreshResult(succeeded: false, detail: "缓存刷新需要已批准的权限辅助服务；没有运行提权命令") }
        return await run { command in
            try await BoundedProcess().run(command, stdoutLimit: 2048, stderrLimit: 2048, deadline: 3)
        }
    }
    internal static func run(execute: @Sendable (ProcessCommand) async throws -> ProcessResult) async -> CacheRefreshResult {
        var failures: [String] = []
        for command in commands {
            do {
                try Task.checkCancellation()
                let result = try await execute(command)
                if result.timedOut || result.stdoutTruncated || result.stderrTruncated || result.exitCode != 0 {
                    failures.append("\(URL(fileURLWithPath: command.executable).lastPathComponent)（\(result.timedOut ? "超时" : "退出 \(result.exitCode)")）")
                }
            } catch is CancellationError {
                return CacheRefreshResult(succeeded: false, detail: "缓存刷新已取消；已写入的 hosts 规则不因此自动回滚")
            } catch { failures.append("\(URL(fileURLWithPath: command.executable).lastPathComponent)（启动失败）") }
        }
        return failures.isEmpty
            ? CacheRefreshResult(succeeded: true, detail: "系统 DNS 缓存刷新命令已完成；不代表浏览器/应用缓存或最终 HTTPS 核验已通过")
            : CacheRefreshResult(succeeded: false, detail: "缓存刷新未全部完成：\(failures.joined(separator: "、"))；hosts 写入与缓存刷新是独立状态")
    }
}

/// Exactly one serial lifecycle owner. A cancelled request cannot finish or release a probe
/// concurrency slot until Foundation has observed/reaped the child. Pipe storage is bounded,
/// reads are fixed-size, and even an output-saturating process cannot starve cancellation.
private final class ProcessExecution: @unchecked Sendable {
    private let queue = DispatchQueue(label: "dev.edgeswitch.bounded-process", qos: .utility)
    private let command: ProcessCommand
    private let stdoutLimit: Int, stderrLimit: Int
    private let deadline: Double
    private let process = Process()
    private let stdoutPipe = Pipe(), stderrPipe = Pipe()
    private var stdoutSource: DispatchSourceRead?, stderrSource: DispatchSourceRead?
    private var timer: DispatchSourceTimer?
    private var continuation: CheckedContinuation<ProcessResult, Error>?
    private var stdout = Data(), stderr = Data()
    private var stdoutTruncated = false, stderrTruncated = false
    private var cancelled = false, timedOut = false, stopping = false, finished = false
    private var launched = false, exited = false, stdoutEOF = false, stderrEOF = false

    init(command: ProcessCommand, stdoutLimit: Int, stderrLimit: Int, deadline: Double) {
        self.command = command; self.stdoutLimit = stdoutLimit; self.stderrLimit = stderrLimit; self.deadline = deadline
    }
    func start(_ continuation: CheckedContinuation<ProcessResult, Error>) {
        queue.async { self.launch(continuation) }
    }
    func cancel() {
        queue.async {
            guard !self.finished else { return }
            self.cancelled = true
            self.stop()
        }
    }
    private func launch(_ continuation: CheckedContinuation<ProcessResult, Error>) {
        self.continuation = continuation
        guard !cancelled else { finish(error: CancellationError()); return }
        process.executableURL = URL(fileURLWithPath: command.executable)
        process.arguments = command.arguments
        process.environment = command.environment
        process.currentDirectoryURL = URL(fileURLWithPath: "/")
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = stdoutPipe; process.standardError = stderrPipe
        process.terminationHandler = { [self] p in
            queue.async { [self] in
                // terminationHandler is off Foundation's termination machinery; waiting here
                // only acknowledges the already terminated child and provides an explicit reap.
                p.waitUntilExit()
                exited = true
                drain(isStdout: true); drain(isStdout: false)
                // Only curl is used in production and it never starts descendants. If an internal
                // test fixture leaves inherited writers, do not wait indefinitely for their EOF.
                closeRead(isStdout: true); closeRead(isStdout: false)
                finish(error: cancelled ? CancellationError() : nil)
            }
        }
        configureRead(isStdout: true); configureRead(isStdout: false)
        do {
            try process.run()
            launched = true
            // The child has duplicated its descriptors; remove the parent's write ends so EOF
            // accurately denotes child exit, not an accidentally retained Pipe instance.
            stdoutPipe.fileHandleForWriting.closeFile(); stderrPipe.fileHandleForWriting.closeFile()
            let deadlineTimer = DispatchSource.makeTimerSource(queue: queue)
            deadlineTimer.schedule(deadline: .now() + deadline)
            deadlineTimer.setEventHandler { [self] in
                guard !finished, !exited else { return }
                timedOut = true; stop()
            }
            timer = deadlineTimer; deadlineTimer.resume()
            if cancelled { stop() }
        } catch {
            stdoutPipe.fileHandleForWriting.closeFile(); stderrPipe.fileHandleForWriting.closeFile()
            closeRead(isStdout: true); closeRead(isStdout: false)
            finish(error: EdgeSwitchError.unavailable("无法启动受限进程：\(error.localizedDescription)"))
        }
    }
    private func configureRead(isStdout: Bool) {
        let handle = isStdout ? stdoutPipe.fileHandleForReading : stderrPipe.fileHandleForReading
        let fd = handle.fileDescriptor
        _ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK)
        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        source.setEventHandler { [self] in drain(isStdout: isStdout) }
        source.setCancelHandler { handle.closeFile() }
        if isStdout { stdoutSource = source } else { stderrSource = source }
        source.resume()
    }
    private func drain(isStdout: Bool) {
        guard !(isStdout ? stdoutEOF : stderrEOF) else { return }
        let fd = (isStdout ? stdoutPipe : stderrPipe).fileHandleForReading.fileDescriptor
        var bytes = [UInt8](repeating: 0, count: 4096)
        // Yield after at most 128 KiB discarded input to let deadline/cancel events run.
        for _ in 0..<32 {
            let n = bytes.withUnsafeMutableBytes { Darwin.read(fd, $0.baseAddress, $0.count) }
            if n > 0 {
                let count = isStdout ? stdout.count : stderr.count
                let limit = isStdout ? stdoutLimit : stderrLimit
                let take = min(n, max(0, limit - count))
                if take > 0 {
                    if isStdout { stdout.append(contentsOf: bytes.prefix(take)) }
                    else { stderr.append(contentsOf: bytes.prefix(take)) }
                }
                if take < n {
                    if isStdout { stdoutTruncated = true } else { stderrTruncated = true }
                    stop()
                }
            } else if n == 0 { closeRead(isStdout: isStdout); return }
            else if errno == EINTR { continue }
            else if errno == EAGAIN || errno == EWOULDBLOCK { return }
            else { closeRead(isStdout: isStdout); return }
        }
    }
    private func closeRead(isStdout: Bool) {
        if isStdout {
            guard !stdoutEOF else { return }; stdoutEOF = true
            stdoutSource?.cancel(); stdoutSource = nil
        } else {
            guard !stderrEOF else { return }; stderrEOF = true
            stderrSource?.cancel(); stderrSource = nil
        }
    }
    private func stop() {
        guard launched, !exited, !finished, !stopping else { return }
        stopping = true
        if process.isRunning { _ = Darwin.kill(process.processIdentifier, SIGTERM) }
        queue.asyncAfter(deadline: .now() + 0.25) { [self] in
            // Guard the owned Process state at the moment of escalation. Never retain a naked
            // PID for a delayed kill after the process is reaped (PID reuse).
            guard launched, !exited, !finished, process.isRunning else { return }
            _ = Darwin.kill(process.processIdentifier, SIGKILL)
        }
    }
    private func finish(error: Error?) {
        guard !finished else { return }
        // Normal completion, deadline and cancellation all go through terminationHandler.
        guard !launched || exited else { return }
        finished = true; timer?.cancel(); timer = nil; process.terminationHandler = nil
        closeRead(isStdout: true); closeRead(isStdout: false)
        let c = continuation; continuation = nil
        if let error { c?.resume(throwing: error) }
        else {
            c?.resume(returning: ProcessResult(exitCode: process.terminationStatus, stdout: stdout, stderr: stderr,
                timedOut: timedOut, stdoutTruncated: stdoutTruncated, stderrTruncated: stderrTruncated,
                processID: process.processIdentifier))
        }
    }
}

/// Observed system addresses may be private; canonicalize them without treating them as
/// approved public candidates. Public candidate validation remains in IPValidator.
internal func canonicalObservedAddress(_ input: String) -> String? {
    var v4 = in_addr(), v6 = in6_addr()
    var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
    if inet_pton(AF_INET, input, &v4) == 1 {
        guard inet_ntop(AF_INET, &v4, &buffer, socklen_t(buffer.count)) != nil else { return nil }
    } else if inet_pton(AF_INET6, input, &v6) == 1 {
        guard inet_ntop(AF_INET6, &v6, &buffer, socklen_t(buffer.count)) != nil else { return nil }
    } else { return nil }
    return String(cString: buffer)
}
