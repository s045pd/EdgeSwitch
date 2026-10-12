using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace EdgeSwitch.Platform;

internal static class NativeMethods
{
    internal const uint ReadControl = 0x00020000, WriteDac = 0x00040000, WriteOwner = 0x00080000;
    internal const uint GenericRead = 0x80000000, GenericWrite = 0x40000000;
    internal const uint OpenReparsePoint = 0x00200000, BackupSemantics = 0x02000000;
    internal const uint SecurityParts = 1 | 2 | 4, LabelSecurity = 0x10;
    [StructLayout(LayoutKind.Sequential)] internal struct AclSizeInfo { public uint Count, BytesInUse, BytesFree; }
    [StructLayout(LayoutKind.Sequential)] internal struct SecurityAttributes { public int Length; public nint Descriptor; [MarshalAs(UnmanagedType.Bool)] public bool Inherit; }
    [StructLayout(LayoutKind.Sequential)] internal struct FileInfo
    {
        public uint Attributes; public System.Runtime.InteropServices.ComTypes.FILETIME Creation, Access, Write;
        public uint Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
        public string Identity => $"{Volume:x8}:{IndexHigh:x8}{IndexLow:x8}";
    }
    [StructLayout(LayoutKind.Sequential)] internal struct BasicFileInfo { public long Creation, Access, Write, Change; public uint Attributes; }
    [StructLayout(LayoutKind.Sequential)] internal struct Luid { public uint Low; public int High; }
    [StructLayout(LayoutKind.Sequential)] internal struct TokenPrivileges { public uint Count; public Luid Luid; public uint Attributes; }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] internal static extern uint GetSystemDirectory(StringBuilder buffer, uint size);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] internal static extern SafeFileHandle CreateFile(string name, uint access, uint share, nint attributes, uint disposition, uint flags, nint template);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, EntryPoint = "CreateFileW")] internal static extern SafeFileHandle CreateSecureFile(string name, uint access, uint share, ref SecurityAttributes attributes, uint disposition, uint flags, nint template);
    [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] internal static extern bool GetFileInformationByHandle(SafeFileHandle file, out FileInfo info);
    [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] internal static extern bool SetFileInformationByHandle(SafeFileHandle file, int informationClass, ref BasicFileInfo info, uint size);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] internal static extern bool MoveFileEx(string existing, string replacement, uint flags);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] internal static extern bool ReplaceFile(string replaced, string replacement, string backup, uint flags, nint exclude, nint reserved);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] internal static extern bool CreateDirectory(string path, ref SecurityAttributes security);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] internal static extern bool ConvertStringSecurityDescriptorToSecurityDescriptor(string sddl, uint revision, out nint descriptor, out uint size);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] internal static extern bool ConvertSecurityDescriptorToStringSecurityDescriptor(nint descriptor, uint revision, uint information, out nint text, out uint size);
    [DllImport("advapi32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] internal static extern bool GetSecurityDescriptorSacl(nint descriptor, [MarshalAs(UnmanagedType.Bool)] out bool present, out nint sacl, [MarshalAs(UnmanagedType.Bool)] out bool defaulted);
    [DllImport("advapi32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] internal static extern bool GetAclInformation(nint acl, out AclSizeInfo info, uint size, int informationClass);
    [DllImport("advapi32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] internal static extern bool GetAce(nint acl, uint index, out nint ace);
    [DllImport("advapi32.dll")] [return: MarshalAs(UnmanagedType.Bool)] internal static extern bool IsValidSid(nint sid);
    [DllImport("advapi32.dll")] internal static extern uint GetSecurityInfo(SafeFileHandle handle, int objectType, uint information, out nint owner, out nint group, out nint dacl, out nint sacl, out nint descriptor);
    [DllImport("advapi32.dll")] internal static extern uint GetSecurityDescriptorLength(nint descriptor);
    [DllImport("advapi32.dll")] internal static extern uint SetSecurityInfo(SafeFileHandle handle, int objectType, uint information, nint owner, nint group, nint dacl, nint sacl);
    [DllImport("advapi32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] internal static extern bool GetSecurityDescriptorOwner(nint descriptor, out nint owner, [MarshalAs(UnmanagedType.Bool)] out bool defaulted);
    [DllImport("advapi32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] internal static extern bool GetSecurityDescriptorGroup(nint descriptor, out nint group, [MarshalAs(UnmanagedType.Bool)] out bool defaulted);
    [DllImport("advapi32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] internal static extern bool GetSecurityDescriptorDacl(nint descriptor, [MarshalAs(UnmanagedType.Bool)] out bool present, out nint dacl, [MarshalAs(UnmanagedType.Bool)] out bool defaulted);
    [DllImport("kernel32.dll")] internal static extern nint LocalFree(nint value);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] internal static extern SafePipeHandle CreateNamedPipe(string name, uint openMode, uint pipeMode, uint instances, uint outBuffer, uint inBuffer, uint timeout, ref SecurityAttributes security);
    [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] internal static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe, out uint pid);
    [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] internal static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint pid);
    [DllImport("kernel32.dll", SetLastError = true)] internal static extern SafeProcessHandle OpenProcess(uint access, [MarshalAs(UnmanagedType.Bool)] bool inherit, int pid);
    [DllImport("kernel32.dll")] internal static extern nint GetCurrentProcess();
    [DllImport("kernel32.dll", SetLastError = true)] internal static extern uint GetProcessId(SafeProcessHandle process);
    [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] internal static extern bool ProcessIdToSessionId(uint pid, out uint session);
    [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] internal static extern bool GetExitCodeProcess(SafeProcessHandle process, out uint code);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] internal static extern bool QueryFullProcessImageName(SafeProcessHandle process, uint flags, StringBuilder path, ref uint length);
    [DllImport("advapi32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] internal static extern bool OpenProcessToken(SafeProcessHandle process, uint access, out SafeAccessTokenHandle token);
    [DllImport("advapi32.dll", SetLastError = true, EntryPoint = "OpenProcessToken")] [return: MarshalAs(UnmanagedType.Bool)] internal static extern bool OpenCurrentProcessToken(nint process, uint access, out SafeAccessTokenHandle token);
    [DllImport("advapi32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] internal static extern bool GetTokenInformation(SafeAccessTokenHandle token, int informationClass, out int value, int size, out int returned);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] internal static extern bool LookupPrivilegeValue(string? system, string name, out Luid luid);
    [DllImport("advapi32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] internal static extern bool AdjustTokenPrivileges(SafeAccessTokenHandle token, bool disableAll, ref TokenPrivileges newState, uint bufferLength, out TokenPrivileges previous, out uint returned);
    [DllImport("dnsapi.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] internal static extern bool DnsFlushResolverCache();
    internal static Win32Exception Error(string operation) => new(Marshal.GetLastWin32Error(), operation);
}

internal sealed class SecurityDescriptor : IDisposable
{
    private nint value;
    public NativeMethods.SecurityAttributes Attributes => new() { Length = Marshal.SizeOf<NativeMethods.SecurityAttributes>(), Descriptor = value };
    public nint Owner => NativeMethods.GetSecurityDescriptorOwner(value, out var owner, out _) ? owner : throw NativeMethods.Error("无效所有者描述符");
    public nint Group => NativeMethods.GetSecurityDescriptorGroup(value, out var group, out _) ? group : throw NativeMethods.Error("无效组描述符");
    public nint Dacl => NativeMethods.GetSecurityDescriptorDacl(value, out var present, out var dacl, out _) && present && dacl != 0 ? dacl : throw new UnauthorizedAccessException("拒绝缺失 DACL");
    public nint Sacl => NativeMethods.GetSecurityDescriptorSacl(value, out var present, out var sacl, out _) ? (present ? sacl : 0) : throw NativeMethods.Error("无效标签描述符");
    public SecurityDescriptor(string sddl)
    { if (!NativeMethods.ConvertStringSecurityDescriptorToSecurityDescriptor(sddl, 1, out value, out _)) throw NativeMethods.Error("安全描述符无效"); }
    public void Dispose() { if (value != 0) NativeMethods.LocalFree(value); value = 0; }
}

// Enables ONE existing privilege and restores its exact previous state. No privilege is granted,
// no token/process DACL is relaxed, and a missing privilege is a hard failure.
internal sealed class PrivilegeScope : IDisposable
{
    private readonly SafeAccessTokenHandle token;
    private NativeMethods.TokenPrivileges previous;
    private bool disposed;
    internal PrivilegeScope(string name)
    {
        if (!NativeMethods.OpenCurrentProcessToken(NativeMethods.GetCurrentProcess(), 0x28, out token))
            throw NativeMethods.Error("无法取得当前权限令牌");
        try
        {
            if (!NativeMethods.LookupPrivilegeValue(null, name, out var luid)) throw NativeMethods.Error("无法核验所需权限");
            var next = new NativeMethods.TokenPrivileges { Count = 1, Luid = luid, Attributes = 2 };
            if (!NativeMethods.AdjustTokenPrivileges(token, false, ref next, (uint)Marshal.SizeOf<NativeMethods.TokenPrivileges>(), out previous, out _) || Marshal.GetLastWin32Error() != 0)
                throw new UnauthorizedAccessException("管理员令牌缺少操作所需的现有权限；没有降低保护");
        }
        catch { token.Dispose(); throw; }
    }
    public void Dispose()
    {
        if (disposed) return;
        disposed = true;
        try
        {
            if (previous.Count != 0 && (!NativeMethods.AdjustTokenPrivileges(token, false, ref previous, (uint)Marshal.SizeOf<NativeMethods.TokenPrivileges>(), out _, out _) || Marshal.GetLastWin32Error() != 0))
                throw new UnauthorizedAccessException("无法恢复权限令牌状态；停止本次操作");
        }
        finally { token.Dispose(); }
    }
}
