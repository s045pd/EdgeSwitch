import Foundation
import Darwin

final class OwnedFD {
    let raw: Int32
    init(_ raw: Int32) throws { guard raw >= 0 else { throw EdgeSwitchError.io("系统文件操作失败（errno \(errno)）") }; self.raw = raw }
    deinit { close(raw) }
}
struct FileSnapshot { let data: Data; let info: stat }
enum SafeFileIO {
    static func checkDirectory(_ fd: Int32, owner: uid_t, privateMode: Bool = false) throws {
        var s = stat(); guard fstat(fd, &s) == 0, (s.st_mode & S_IFMT) == S_IFDIR, s.st_uid == owner, (s.st_mode & (privateMode ? 0o077 : 0o022)) == 0 else { throw EdgeSwitchError.permission("受信目录所有者/权限异常；停止操作") }
    }
    static func directory(_ path: String, owner: uid_t, privateMode: Bool = false) throws -> OwnedFD {
        let fd = try OwnedFD(open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)); try checkDirectory(fd.raw, owner: owner, privateMode: privateMode); return fd
    }
    static func childDirectory(_ parent: Int32, name: String, owner: uid_t) throws -> OwnedFD {
        if mkdirat(parent, name, 0o700) != 0 && errno != EEXIST { throw EdgeSwitchError.io("无法创建受限状态目录") }
        let fd = try OwnedFD(openat(parent, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)); try checkDirectory(fd.raw, owner: owner, privateMode: true); return fd
    }
    static func snapshot(_ parent: Int32, name: String, owner: uid_t, maxBytes: Int = 1_048_576) throws -> FileSnapshot {
        let fd = try OwnedFD(openat(parent, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)); return try snapshot(fd: fd.raw, owner: owner, maxBytes: maxBytes)
    }
    static func snapshot(fd: Int32, owner: uid_t, maxBytes: Int = 1_048_576) throws -> FileSnapshot {
        var before = stat(); guard fstat(fd, &before) == 0, (before.st_mode & S_IFMT) == S_IFREG, before.st_nlink == 1, before.st_uid == owner, (before.st_mode & 0o7022) == 0,
              before.st_size >= 0, before.st_size <= maxBytes else { throw EdgeSwitchError.permission("文件类型、所有者、权限、硬链接或大小异常") }
        guard lseek(fd, 0, SEEK_SET) >= 0 else { throw EdgeSwitchError.io("文件定位失败") }
        var data = Data(); var buffer = [UInt8](repeating: 0, count: 8192)
        while true {
            let count = Darwin.read(fd, &buffer, buffer.count)
            if count < 0 { if errno == EINTR { continue }; throw EdgeSwitchError.io("文件读取失败") }
            if count == 0 { break }; data.append(contentsOf: buffer.prefix(count))
            guard data.count <= maxBytes else { throw EdgeSwitchError.invalid("文件读取超过安全上限") }
        }
        var after = stat(); guard fstat(fd, &after) == 0, before.st_ino == after.st_ino, before.st_size == after.st_size, before.st_mtimespec.tv_sec == after.st_mtimespec.tv_sec, before.st_mtimespec.tv_nsec == after.st_mtimespec.tv_nsec, data.count == before.st_size else { throw EdgeSwitchError.versionConflict }
        return FileSnapshot(data: data, info: after)
    }
    static func writeAll(_ data: Data, fd: Int32) throws {
        try data.withUnsafeBytes { p in
            var done = 0
            while done < data.count {
                let n = Darwin.write(fd, p.baseAddress!.advanced(by: done), data.count-done)
                if n < 0 { if errno == EINTR { continue }; throw EdgeSwitchError.io("磁盘写入失败（errno \(errno)）") }; guard n > 0 else { throw EdgeSwitchError.io("磁盘短写") }; done += n
            }
        }
        guard fsync(fd) == 0 else { throw EdgeSwitchError.io("文件同步失败") }
    }
    static func atomicPrivateWrite(_ data: Data, directory: Int32, name: String, owner: uid_t) throws {
        let temp = ".pending-" + UUID().uuidString
        let fd = try OwnedFD(openat(directory, temp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600))
        defer { unlinkat(directory, temp, 0) }
        guard fchmod(fd.raw, 0o600) == 0 else { throw EdgeSwitchError.io("私有文件权限设置失败") }
        try writeAll(data, fd: fd.raw)
        var existing = stat()
        if fstatat(directory, name, &existing, AT_SYMLINK_NOFOLLOW) == 0 {
            guard (existing.st_mode & S_IFMT) == S_IFREG, existing.st_uid == owner, existing.st_nlink == 1, (existing.st_mode & 0o077) == 0 else { throw EdgeSwitchError.permission("私有状态文件异常") }
        } else if errno != ENOENT { throw EdgeSwitchError.io("状态文件检查失败") }
        guard renameat(directory, temp, directory, name) == 0 else { throw EdgeSwitchError.io("私有状态原子替换失败") }
        guard fsync(directory) == 0 else { throw EdgeSwitchError.io("私有状态目录同步失败；停止系统替换") }
    }
}
public enum SystemHostsReader {
    public static func read() throws -> ManagedState { try document().state }
    public static func document() throws -> HostsDocument {
        let privateFD = try SafeFileIO.directory("/private", owner: 0)
        let directory = try OwnedFD(openat(privateFD.raw, "etc", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)); try SafeFileIO.checkDirectory(directory.raw, owner: 0)
        let snap = try SafeFileIO.snapshot(directory.raw, name: "hosts", owner: 0)
        return try HostsDocument(data: snap.data)
    }
}
