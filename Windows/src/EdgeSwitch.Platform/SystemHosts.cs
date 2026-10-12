using System.Security.AccessControl;
using System.Text;
using EdgeSwitch.Core;

namespace EdgeSwitch.Platform;

public static class SystemHosts
{
    public static string PathName
    {
        get
        {
            if (!Environment.Is64BitProcess) throw new PlatformNotSupportedException("需要 x64 程序");
            var path = new StringBuilder(32768);
            var length = NativeMethods.GetSystemDirectory(path, (uint)path.Capacity);
            if (length == 0 || length >= path.Capacity) throw NativeMethods.Error("无法取得 Windows 系统目录");
            return Path.Combine(path.ToString(), "drivers", "etc", "hosts");
        }
    }
    public static HostsDocument ReadDocument()
    { using var file = OpenForTransaction(); return new(file.Bytes); }
    public static ManagedState Read() => ReadDocument().State;
    public static ChangePreview Preview(IEnumerable<HostMapping> mappings, ChangeAction action = ChangeAction.Apply)
    {
        var document = ReadDocument();
        return document.Preview(new ChangeRequest { Id = Guid.NewGuid(), ExpectedDigest = document.State.Digest, Mappings = mappings.ToList(), Action = action });
    }

    internal static LockedHosts OpenForTransaction(bool securityWrite = false)
    {
        var path = PathName;
        FileSafety.NoReparseAncestors(path);
        for (var parent = Path.GetDirectoryName(path); parent is not null && parent.Length > 3; parent = Path.GetDirectoryName(parent))
            FileSafety.CheckDirectory(parent);
        var stream = FileSafety.OpenCheckedFile(path, securityWrite, out var info, out var security);
        try
        {
            // Unsupported content/attribute transformations are refused rather than removed.
            const uint unsupported = 1 | 0x200 | 0x800 | 0x1000 | 0x4000; // readonly, sparse, compressed, offline, encrypted
            if ((info.Attributes & unsupported) != 0)
                throw new IOException("hosts 具有只读、稀疏、压缩、脱机或加密属性；没有更改其保护");
            return new LockedHosts(stream, info, security, FileSafety.MandatoryLabelByHandle(stream.SafeFileHandle), FileSafety.ReadStream(stream, 1_048_576));
        }
        catch { stream.Dispose(); throw; }
    }
}

internal sealed class LockedHosts(FileStream stream, NativeMethods.FileInfo info, FileSecurity security, string mandatoryLabel, byte[] bytes) : IDisposable
{
    public FileStream Stream { get; } = stream;
    public NativeMethods.FileInfo Info { get; } = info;
    public FileSecurity Security { get; } = security;
    public string MandatoryLabel { get; } = mandatoryLabel;
    public byte[] Bytes { get; } = bytes;
    public void Dispose() => Stream.Dispose();
}
