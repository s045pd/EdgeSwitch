using System.IO.Pipes;
using System.Security.Principal;
using EdgeSwitch.Core;
using EdgeSwitch.Platform;

namespace EdgeSwitch.Writer;

internal static class Program
{
    private static async Task<int> Main(string[] args)
    {
        // Production entry has no configurable target, shell action, test mode or unbounded commands.
        if (args.Length != 6 || args[0] != "--pipe" || args[2] != "--parent" || args[4] != "--nonce" ||
            !PipeProtocol.ValidPipeName(args[1]) || !int.TryParse(args[3], out var parentId) || parentId <= 0 ||
            !PipeProtocol.ValidNonce(args[5]) || !ProcessIdentity.IsElevated()) return 2;
        try
        {
            using var lifetime = new CancellationTokenSource(TimeSpan.FromSeconds(90));
            using var client = new NamedPipeClientStream(".", args[1], PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification);
            await client.ConnectAsync(lifetime.Token);
            // Validation is implemented in the platform adapter to keep native security code centralized.
            var sid = WriterPeer.Validate(client, parentId);
            await PipeProtocol.WriteAsync(client, new PipeHello { Nonce = args[5] }, lifetime.Token);
            var request = await PipeProtocol.ReadAsync<ChangeRequest>(client, lifetime.Token);
            request = RequestValidator.Validate(request);
            var response = HostsWriter.Commit(request, sid);
            await PipeProtocol.WriteAsync(client, new PipeReply { RequestId = request.Id, Result = response }, lifetime.Token);
            return response.Status == WriterStatus.Committed ? 0 : 1;
        }
        catch { return 3; } // Never emit a fabricated success; UI reconciles protected evidence.
    }
}
