using System.Security.Principal;
using System.Runtime.InteropServices;
using System.ComponentModel;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace EdgeSwitch.Platform;

// Pure rejection rules are shared by production checks and disconnected protocol fixtures.
public static class PeerIdentityRules
{
    public static void RequireProcess(int expectedPid, uint pipePid, uint handlePid, uint expectedSession, uint actualSession, bool expectedImage)
    {
        if (expectedPid <= 0 || pipePid != expectedPid || handlePid != expectedPid || expectedSession != actualSession || !expectedImage)
            throw new UnauthorizedAccessException("通信对端 PID、会话或程序映像不匹配");
    }
}

public static class ProcessIdentity
{
    public static bool IsElevated()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return IsElevated(identity.AccessToken) && new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
    }
    internal static bool IsElevated(SafeAccessTokenHandle token) => NativeMethods.GetTokenInformation(token, 20, out var elevated, sizeof(int), out var returned) && returned == sizeof(int) && elevated != 0;

    internal static SafeProcessHandle OpenVerified(int expectedPid, uint pipePid, string expectedImage)
    {
        // Bind the OS pipe peer and session BEFORE a possible privilege-assisted limited open.
        // Limited-query access still obeys the process DACL; an alternate-account UI may deny it.
        if (expectedPid <= 0 || pipePid != expectedPid ||
            !NativeMethods.ProcessIdToSessionId((uint)Environment.ProcessId, out var ours) ||
            !NativeMethods.ProcessIdToSessionId(pipePid, out var theirs) || ours != theirs)
            throw new UnauthorizedAccessException("发起进程 PID 或登录会话不匹配");
        SafeProcessHandle? handle = null;
        try
        {
            handle = NativeMethods.OpenProcess(0x1000, false, expectedPid);
            if (handle.IsInvalid)
            {
                var error = Marshal.GetLastWin32Error(); handle.Dispose();
                if (error != 5) throw new Win32Exception(error, "无法核验对端进程");
                // This privilege is restored before image inspection or any request processing.
                // The returned handle has ONLY PROCESS_QUERY_LIMITED_INFORMATION, never all-access.
                using (new PrivilegeScope("SeDebugPrivilege"))
                {
                    handle = NativeMethods.OpenProcess(0x1000, false, expectedPid);
                    if (handle.IsInvalid) throw NativeMethods.Error("无法取得跨账户的有限查询句柄");
                }
            }
            RequireVerifiedHandle(handle, expectedPid, pipePid, expectedImage);
            return handle;
        }
        catch { handle?.Dispose(); throw; }
    }

    internal static void RequireVerifiedHandle(SafeProcessHandle handle, int expectedPid, uint pipePid, string expectedImage)
    {
        if (handle.IsInvalid || handle.IsClosed) throw new UnauthorizedAccessException("缺少本次进程的有效句柄");
        FileSafety.NoReparseAncestors(expectedImage);
        var buffer = new StringBuilder(32768); uint length = (uint)buffer.Capacity;
        if (!NativeMethods.QueryFullProcessImageName(handle, 0, buffer, ref length) ||
            !NativeMethods.ProcessIdToSessionId((uint)Environment.ProcessId, out var ours) ||
            !NativeMethods.ProcessIdToSessionId((uint)expectedPid, out var theirs) ||
            !NativeMethods.GetExitCodeProcess(handle, out var exitCode) || exitCode != 259)
            throw new UnauthorizedAccessException("对端已经退出或无法核验其会话");
        PeerIdentityRules.RequireProcess(expectedPid, pipePid, NativeMethods.GetProcessId(handle), ours, theirs,
            string.Equals(Path.GetFullPath(buffer.ToString()), Path.GetFullPath(expectedImage), StringComparison.OrdinalIgnoreCase));
    }

    internal static string InitiatorSid(SafeProcessHandle verifiedProcess)
    {
        // The caller has already authenticated the pipe PID/session/image. Alternate-admin UAC
        // must query the ORIGINAL user's token, not assume it equals the writer's account.
        if (NativeMethods.OpenProcessToken(verifiedProcess, 8, out var token)) return ReadSid(token);
        var error = Marshal.GetLastWin32Error();
        token.Dispose();
        if (error != 5) throw new Win32Exception(error, "无法核验发起者令牌");
        using var privilege = new PrivilegeScope("SeDebugPrivilege");
        if (!NativeMethods.OpenProcessToken(verifiedProcess, 8, out token))
        { token.Dispose(); throw NativeMethods.Error("无法核验另一账户的发起者身份"); }
        return ReadSid(token);
    }
    private static string ReadSid(SafeAccessTokenHandle token)
    {
        using (token)
        using (var identity = new WindowsIdentity(token.DangerousGetHandle()))
            return identity.User?.Value ?? throw new UnauthorizedAccessException("发起者缺少有效 SID");
    }
}
