using System.ComponentModel;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Principal;
using EdgeSwitch.Core;

namespace EdgeSwitch.Platform;

public static class TransmissionEvidence
{
    public static WriterStatus FailureStatus(bool requestSendStarted, bool uacCancelled) => requestSendStarted
        ? WriterStatus.Uncertain : uacCancelled ? WriterStatus.Cancelled : WriterStatus.NotWritten;
}

public sealed class ElevationClient
{
    public async Task<WriterResult> CommitAsync(ChangeRequest input, Action<int>? launched = null, CancellationToken cancellationToken = default, Action? beforeRequestSend = null)
    {
        Process? child = null;
        bool requestSendStarted = false;
        try
        {
            var request = RequestValidator.Validate(input);
            cancellationToken.ThrowIfCancellationRequested();
            var writerPath = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "Writer", "EdgeSwitch.Writer.exe"));
            if (!File.Exists(writerPath)) return new WriterResult { Status = WriterStatus.NotWritten, Error = "缺少 Writer 目录，请完整解压程序包" };
            FileSafety.NoReparseAncestors(writerPath);
            var pipeName = "EdgeSwitch.Write." + Guid.NewGuid().ToString("N");
            var nonce = Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
            using var server = PipeProtocol.CreateServer(pipeName);
            child = await Task.Run(() => Process.Start(new ProcessStartInfo(writerPath)
            {
                UseShellExecute = true, Verb = "runas", WorkingDirectory = Path.GetDirectoryName(writerPath)!,
                Arguments = $"--pipe {pipeName} --parent {Environment.ProcessId} --nonce {nonce}"
            }), CancellationToken.None);
            if (child is null) return new WriterResult { Status = WriterStatus.NotWritten, Error = "系统未返回可认证的写入进程；未发送写请求" };
            launched?.Invoke(child.Id);
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(TimeSpan.FromSeconds(90));
            await server.WaitForConnectionAsync(timeout.Token);
            if (!NativeMethods.GetNamedPipeClientProcessId(server.SafePipeHandle, out var pid) || pid != child.Id)
                throw new UnauthorizedAccessException("写入进程身份不匹配");
            // This fresh Process came directly from ShellExecuteEx with NOCLOSEPROCESS.
            // .NET retains that returned handle; SafeHandle does not reopen the alternate
            // administrator's PID. An unelevated initiator cannot assume OpenProcess access.
            ProcessIdentity.RequireVerifiedHandle(child.SafeHandle, child.Id, pid, writerPath);
            // ImpersonateNamedPipeClient uses the last READ message's security context.
            // Reading a small untrusted hello is safe; no request is sent until ALL checks pass.
            var hello = await PipeProtocol.ReadAsync<PipeHello>(server, timeout.Token);
            PipeProtocol.ValidateHello(hello, nonce);
            bool elevated = false;
            server.RunAsClient(() =>
            {
                using var identity = WindowsIdentity.GetCurrent(true);
                elevated = identity is not null && ProcessIdentity.IsElevated(identity.AccessToken) && new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
            });
            if (!elevated || !NativeMethods.GetNamedPipeClientProcessId(server.SafePipeHandle, out var currentPid) || currentPid != pid)
                throw new UnauthorizedAccessException("辅助进程身份改变或未获得本次管理员批准");
            beforeRequestSend?.Invoke(); // Revalidate expiring UI evidence AFTER UAC, before any request byte.
            await PipeProtocol.WriteAsync(server, request, timeout.Token, () => requestSendStarted = true);
            var response = await PipeProtocol.ReadAsync<PipeReply>(server, timeout.Token);
            return PipeProtocol.ValidateReply(response, request);
        }
        catch (Win32Exception ex) when (!requestSendStarted && ex.NativeErrorCode == 1223)
        { return new WriterResult { Status = WriterStatus.Cancelled, Error = "已取消系统授权，规则没有写入" }; }
        catch (Exception ex)
        {
            var status = TransmissionEvidence.FailureStatus(requestSendStarted, false);
            return new WriterResult
            {
                Status = status,
                Error = requestSendStarted ? "请求可能已经送达，结果未确认，请点击核对。" + HostsWriter.SafeError(ex)
                    : "尚未发送任何写请求，规则没有写入，可重新确认后重试。" + HostsWriter.SafeError(ex)
            };
        }
        finally { child?.Dispose(); }
    }
}
