using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace EdgeSwitch.Platform;

internal static class FileSafety
{
    internal const string AdminSddl = "O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)";
    internal const AccessControlSections SecurityParts = AccessControlSections.Owner | AccessControlSections.Group | AccessControlSections.Access;
    private static readonly HashSet<string> TrustedWriters = ["S-1-5-18", "S-1-5-32-544", "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"];
    private const FileSystemRights WriteMask = FileSystemRights.Write | FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;

    internal static void NoReparseAncestors(string path)
    {
        var current = Path.GetFullPath(path);
        while (!string.IsNullOrEmpty(current))
        {
            if ((File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0)
                throw new IOException("拒绝重解析点／链接路径");
            current = Path.GetDirectoryName(current);
        }
    }

    internal static FileSecurity SecurityByHandle(SafeFileHandle handle)
    {
        var error = NativeMethods.GetSecurityInfo(handle, 1, NativeMethods.SecurityParts, out _, out _, out _, out _, out var descriptor);
        if (error != 0) throw new Win32Exception((int)error, "无法读取已打开文件的安全描述符");
        try
        {
            var length = NativeMethods.GetSecurityDescriptorLength(descriptor);
            if (length is 0 or > 65_536) throw new IOException("安全描述符超过安全上限");
            var bytes = new byte[length]; Marshal.Copy(descriptor, bytes, 0, bytes.Length);
            var security = new FileSecurity(); security.SetSecurityDescriptorBinaryForm(bytes, SecurityParts);
            CheckSecurity(security);
            return security;
        }
        finally { if (descriptor != 0) NativeMethods.LocalFree(descriptor); }
    }

    internal static string MandatoryLabelByHandle(SafeFileHandle handle)
    {
        var error = NativeMethods.GetSecurityInfo(handle, 1, NativeMethods.LabelSecurity, out _, out _, out _, out var sacl, out var descriptor);
        if (error != 0) throw new Win32Exception((int)error, "无法核验文件强制完整性标签");
        try { return LabelSnapshot(descriptor, sacl); }
        finally { if (descriptor != 0) NativeMethods.LocalFree(descriptor); }
    }
    private static string LabelSnapshot(nint descriptor, nint sacl)
    {
        if (!ValidateLabelAcl(sacl)) return ""; // Unlabeled objects have the OS default medium policy.
        nint text = 0;
        try
        {
            if (!NativeMethods.ConvertSecurityDescriptorToStringSecurityDescriptor(descriptor, 1, NativeMethods.LabelSecurity, out text, out var length) ||
                length == 0 || length > JournalValidation.MaximumLabelSnapshotCharacters + 1)
                throw new IOException("不能完整记录此文件的强制完整性标签");
            var snapshot = Marshal.PtrToStringUni(text) ?? throw new IOException("缺少强制完整性标签快照");
            if (snapshot.Length > JournalValidation.MaximumLabelSnapshotCharacters) throw new IOException("强制完整性标签快照过大");
            return snapshot;
        }
        finally { if (text != 0) NativeMethods.LocalFree(text); }
    }
    // Label-only query/set use READ_CONTROL / WRITE_OWNER. We never request full audit SACL
    // access or SeSecurityPrivilege and never grant a relabel privilege to make a write work.
    internal static void SetMandatoryLabel(SafeFileHandle handle, string snapshot)
    {
        using var descriptor = LabelDescriptor(snapshot);
        if (LabelSnapshot(descriptor.Attributes.Descriptor, descriptor.Sacl) != snapshot) throw new IOException("强制完整性标签快照不能无损回读");
        var error = NativeMethods.SetSecurityInfo(handle, 1, NativeMethods.LabelSecurity, 0, 0, 0, descriptor.Sacl);
        if (error != 0) throw new Win32Exception((int)error, "不能保留原强制完整性标签；未降低目标保护");
        if (MandatoryLabelByHandle(handle) != snapshot) throw new IOException("阶段文件的强制完整性标签回读不一致");
    }
    internal static void ValidateSnapshots(string security, string mandatoryLabel)
    {
        JournalValidation.RequireSnapshotBounds(security, mandatoryLabel);
        var restored = FromSnapshot(security);
        using var label = LabelDescriptor(mandatoryLabel);
        JournalValidation.RequireSnapshotRoundTrip(security, mandatoryLabel, Fingerprint(restored), LabelSnapshot(label.Attributes.Descriptor, label.Sacl));
    }
    private static SecurityDescriptor LabelDescriptor(string snapshot)
    {
        if (snapshot is null || snapshot.Length > JournalValidation.MaximumLabelSnapshotCharacters || snapshot.Contains('\0') || snapshot.Length != 0 &&
            (!snapshot.StartsWith("S:", StringComparison.Ordinal) || snapshot.Contains("O:", StringComparison.Ordinal) || snapshot.Contains("G:", StringComparison.Ordinal) || snapshot.Contains("D:", StringComparison.Ordinal)))
            throw new IOException("不支持的强制完整性标签快照");
        var descriptor = new SecurityDescriptor(snapshot.Length == 0 ? "S:" : snapshot);
        try { ValidateLabelAcl(descriptor.Sacl); return descriptor; }
        catch { descriptor.Dispose(); throw; }
    }
    private static bool ValidateLabelAcl(nint acl)
    {
        if (acl == 0) return false;
        if (!NativeMethods.GetAclInformation(acl, out var info, (uint)Marshal.SizeOf<NativeMethods.AclSizeInfo>(), 2) || info.BytesInUse > 4096 || info.Count > 1)
            throw new IOException("不支持的强制完整性标签 ACL");
        if (info.Count == 0) return false;
        if (!NativeMethods.GetAce(acl, 0, out var ace) || Marshal.ReadByte(ace) != 0x11 ||
            (Marshal.ReadByte(ace, 1) & ~0x1f) != 0 || (ushort)Marshal.ReadInt16(ace, 2) < 20 ||
            ((uint)Marshal.ReadInt32(ace, 4) & ~7u) != 0 || !NativeMethods.IsValidSid(ace + 8))
            throw new IOException("拒绝未知强制完整性标签规则");
        var sid = new SecurityIdentifier(ace + 8).Value;
        if (sid is not ("S-1-16-0" or "S-1-16-4096" or "S-1-16-8192" or "S-1-16-8448" or "S-1-16-12288" or "S-1-16-16384" or "S-1-16-20480"))
            throw new IOException("拒绝未知强制完整性级别");
        return true;
    }

    internal static FileSecurity CheckFileSecurity(string path)
    {
        using var stream = OpenCheckedFile(path, false, out _, out var security);
        return security;
    }

    internal static void CheckDirectory(string path, bool requirePrivate = false)
    {
        NoReparseAncestors(path);
        using var handle = NativeMethods.CreateFile(path, NativeMethods.ReadControl, 1 | 2 | 4, 0, 3, NativeMethods.OpenReparsePoint | NativeMethods.BackupSemantics, 0);
        if (handle.IsInvalid) throw NativeMethods.Error("无法核验事务目录");
        if (!NativeMethods.GetFileInformationByHandle(handle, out var info) || (info.Attributes & 0x400) != 0 || (info.Attributes & 0x10) == 0)
            throw new IOException("事务目录不是安全的普通目录");
        var security = SecurityByHandle(handle);
        if (requirePrivate) RequirePrivate(security);
    }

    private static void CheckSecurity(FileSystemSecurity security)
    {
        if (security.GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier owner || !TrustedWriters.Contains(owner.Value))
            throw new UnauthorizedAccessException("系统文件／事务目录所有者不安全，已停止");
        var raw = new RawSecurityDescriptor(security.GetSecurityDescriptorBinaryForm(), 0);
        if (raw.DiscretionaryAcl is null) throw new UnauthorizedAccessException("拒绝无 DACL 的系统文件");
        foreach (GenericAce ace in raw.DiscretionaryAcl)
        {
            if ((ace.AceFlags & AceFlags.InheritOnly) != 0) continue;
            if (ace is not CommonAce common || common.IsCallback || common.AceQualifier is not (AceQualifier.AccessAllowed or AceQualifier.AccessDenied))
                throw new UnauthorizedAccessException("不能完整验证此类型的文件访问规则");
            if (common.AceQualifier == AceQualifier.AccessAllowed &&
                (((uint)common.AccessMask & 0x50000000) != 0 || (common.AccessMask & (int)WriteMask) != 0) && !TrustedWriters.Contains(common.SecurityIdentifier.Value))
                throw new UnauthorizedAccessException("系统文件／事务目录可被非管理员改写，已停止");
        }
    }

    internal static bool IsPrivate(FileSecurity security)
    {
        var raw = new RawSecurityDescriptor(security.GetSecurityDescriptorBinaryForm(), 0);
        if (!security.AreAccessRulesProtected || raw.DiscretionaryAcl is null) return false;
        return raw.DiscretionaryAcl.Cast<GenericAce>().All(ace => (ace.AceFlags & AceFlags.InheritOnly) != 0 ||
            ace is CommonAce common && !common.IsCallback && (common.AceQualifier != AceQualifier.AccessAllowed || TrustedWriters.Contains(common.SecurityIdentifier.Value)));
    }
    internal static void RequirePrivate(FileSecurity security)
    { if (!IsPrivate(security)) throw new UnauthorizedAccessException("完整事务文件的独立 ACL 不是管理员专用；拒绝依赖目录隐藏保护内容"); }

    internal static string Fingerprint(FileSecurity security) => security.GetSecurityDescriptorSddlForm(SecurityParts);
    internal static FileSecurity FromSnapshot(string sddl)
    {
        JournalValidation.RequireSnapshotBounds(sddl, "");
        var security = new FileSecurity(); security.SetSecurityDescriptorSddlForm(sddl, SecurityParts); CheckSecurity(security);
        if (security.GetSecurityDescriptorBinaryForm().Length > 65_536) throw new IOException("恢复后的安全描述符超过安全上限");
        JournalValidation.RequireSnapshotRoundTrip(sddl, "", Fingerprint(security), "");
        return security;
    }
    internal static FileSecurity PrivateWithOwner(FileSecurity original)
    {
        CheckSecurity(original);
        var raw = new RawSecurityDescriptor(original.GetSecurityDescriptorBinaryForm(), 0);
        var acl = new RawAcl(raw.DiscretionaryAcl!.Revision, raw.DiscretionaryAcl.Count);
        foreach (CommonAce ace in raw.DiscretionaryAcl)
        {
            if (ace.AceQualifier == AceQualifier.AccessAllowed && !TrustedWriters.Contains(ace.SecurityIdentifier.Value)) continue;
            var copy = ace.Copy();
            copy.AceFlags &= ~AceFlags.Inherited;
            acl.InsertAce(acl.Count, copy); // Retain every deny and every original trusted grant; add no grant.
        }
        var descriptor = new RawSecurityDescriptor(ControlFlags.DiscretionaryAclPresent | ControlFlags.DiscretionaryAclProtected | ControlFlags.SelfRelative,
            raw.Owner, raw.Group, null, acl);
        var bytes = new byte[descriptor.BinaryLength]; descriptor.GetBinaryForm(bytes, 0);
        var security = new FileSecurity(); security.SetSecurityDescriptorBinaryForm(bytes, SecurityParts);
        RequirePrivate(security); return security;
    }
    internal static bool MatchesPrivateSecurity(FileSecurity actual, FileSecurity original)
    {
        static string Normalize(FileSecurity value)
        {
            var raw = new RawSecurityDescriptor(value.GetSecurityDescriptorBinaryForm(), 0);
            // AUTO_INHERITED is bookkeeping, not an access grant. The protected bit and every
            // ACE (including inheritance flags), owner and group remain part of this comparison.
            raw.SetFlags(raw.ControlFlags & ~(ControlFlags.DiscretionaryAclAutoInherited | ControlFlags.DiscretionaryAclAutoInheritRequired));
            return raw.GetSddlForm(SecurityParts);
        }
        return IsPrivate(actual) && Normalize(actual) == Normalize(PrivateWithOwner(original));
    }
    internal static void SetSecurity(SafeFileHandle handle, FileSecurity security, bool ownerAndGroup)
    {
        CheckSecurity(security);
        var information = ownerAndGroup ? NativeMethods.SecurityParts : 4u;
        information |= security.AreAccessRulesProtected ? 0x80000000u : 0x20000000u;
        using var descriptor = new SecurityDescriptor(Fingerprint(security));
        var error = NativeMethods.SetSecurityInfo(handle, 1, information, ownerAndGroup ? descriptor.Owner : 0, ownerAndGroup ? descriptor.Group : 0, descriptor.Dacl, 0);
        if (error != 0) throw new Win32Exception((int)error, "无法保留文件安全属性");
        var actual = SecurityByHandle(handle);
        if (ownerAndGroup && Fingerprint(actual) != Fingerprint(security))
            throw new IOException("文件所有者／DACL 回读与安全快照不符");
    }
    internal static void MakePrivate(SafeFileHandle handle)
    {
        var original = SecurityByHandle(handle);
        var privateSecurity = PrivateWithOwner(original);
        SetSecurity(handle, privateSecurity, ownerAndGroup: false); // Remove grants only; keep owner/group and deny rules.
        RequirePrivate(SecurityByHandle(handle));
    }

    internal static void CreateDirectorySecure(string path, string sddl = AdminSddl, bool mustBeNew = false)
    {
        NoReparseAncestors(Path.GetDirectoryName(path)!);
        using var descriptor = new SecurityDescriptor(sddl);
        var attributes = descriptor.Attributes;
        if (!NativeMethods.CreateDirectory(path, ref attributes))
        {
            var error = Marshal.GetLastWin32Error();
            if (error != 183 || mustBeNew) throw new Win32Exception(error, "无法创建新的安全事务目录；保留现有证据");
        }
        CheckDirectory(path, sddl == AdminSddl);
    }

    internal static void WriteNew(string path, byte[] bytes, string sddl = AdminSddl)
    {
        CheckDirectory(Path.GetDirectoryName(path)!);
        using var descriptor = new SecurityDescriptor(sddl);
        var attributes = descriptor.Attributes;
        using var handle = NativeMethods.CreateSecureFile(path, NativeMethods.GenericRead | NativeMethods.GenericWrite | NativeMethods.ReadControl, 0, ref attributes, 1, 0x80000000 | NativeMethods.OpenReparsePoint, 0);
        if (handle.IsInvalid) throw NativeMethods.Error("无法创建事务文件");
        var security = SecurityByHandle(handle);
        if (sddl == AdminSddl) RequirePrivate(security);
        using var stream = new FileStream(handle, FileAccess.ReadWrite);
        stream.Write(bytes); stream.Flush(true);
    }

    internal static void AtomicWrite(string path, byte[] bytes, string sddl = AdminSddl)
    {
        var temp = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        WriteNew(temp, bytes, sddl);
        try
        {
            if (File.Exists(path)) { NoReparseAncestors(path); CheckFileSecurity(path); }
            if (!NativeMethods.MoveFileEx(temp, path, 1 | 8)) throw NativeMethods.Error("无法持久替换事务记录");
        }
        finally { if (File.Exists(temp)) File.Delete(temp); }
    }

    internal static FileStream OpenCheckedFile(string path, bool securityWrite, out NativeMethods.FileInfo info, out FileSecurity security, bool attributeWrite = false, bool ownerWrite = false)
    {
        NoReparseAncestors(path);
        var access = NativeMethods.GenericRead | NativeMethods.ReadControl | (securityWrite ? NativeMethods.WriteDac : 0) | (ownerWrite ? NativeMethods.WriteOwner : 0) | (attributeWrite ? 0x100u : 0);
        var handle = NativeMethods.CreateFile(path, access, 1 | 4, 0, 3, NativeMethods.OpenReparsePoint, 0);
        if (handle.IsInvalid) { handle.Dispose(); throw NativeMethods.Error("无法打开安全文件"); }
        try
        {
            if (!NativeMethods.GetFileInformationByHandle(handle, out info)) throw NativeMethods.Error("无法核验文件身份");
            if (info.Links != 1 || (info.Attributes & (0x400u | 0x10u)) != 0) throw new IOException("拒绝链接或非普通文件");
            security = SecurityByHandle(handle); // Security belongs to THIS same identity-bearing handle.
            return new FileStream(handle, FileAccess.Read);
        }
        catch { handle.Dispose(); throw; }
    }
    internal static byte[] ReadBounded(string path, int max = 1_048_576)
    {
        using var stream = OpenCheckedFile(path, false, out _, out _);
        return ReadStream(stream, max);
    }
    internal static byte[] ReadPrivate(string path, int max = 1_048_576)
    {
        using var stream = OpenCheckedFile(path, false, out _, out var security);
        RequirePrivate(security); return ReadStream(stream, max);
    }
    internal static byte[] ReadStream(FileStream stream, int max)
    {
        if (stream.Length > max) throw new IOException("文件超过安全上限");
        var bytes = new byte[checked((int)stream.Length)];
        stream.Position = 0; stream.ReadExactly(bytes);
        if (stream.ReadByte() != -1) throw new IOException("读取期间文件发生变化");
        return bytes;
    }
    internal static void SetAttributes(SafeFileHandle handle, uint attributes)
    {
        var info = new NativeMethods.BasicFileInfo { Attributes = attributes };
        if (!NativeMethods.SetFileInformationByHandle(handle, 0, ref info, (uint)Marshal.SizeOf<NativeMethods.BasicFileInfo>()))
            throw NativeMethods.Error("无法保留文件属性");
    }
}
