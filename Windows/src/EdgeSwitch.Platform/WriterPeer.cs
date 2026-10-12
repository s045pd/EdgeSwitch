using System.IO.Pipes;

namespace EdgeSwitch.Platform;

public static class WriterPeer
{
    public static string Validate(NamedPipeClientStream client, int expectedPid)
    {
        if (!NativeMethods.GetNamedPipeServerProcessId(client.SafePipeHandle, out var pid) || pid != expectedPid)
            throw new UnauthorizedAccessException("发起进程身份不匹配");
        using var parent = ProcessIdentity.OpenVerified(expectedPid, pid, Path.Combine(AppContext.BaseDirectory, "..", "EdgeSwitch.exe"));
        var sid = ProcessIdentity.InitiatorSid(parent);
        // Hold the verified process handle across token lookup and recheck the connected peer.
        if (!NativeMethods.GetNamedPipeServerProcessId(client.SafePipeHandle, out var currentPid) || currentPid != pid)
            throw new UnauthorizedAccessException("通信对端在身份核验期间发生变化");
        return sid;
    }
}
