using System.Buffers.Binary;
using System.Text;
using System.Text.Json;
using EdgeSwitch.Core;
using EdgeSwitch.Platform;

namespace EdgeSwitch.Tests;

internal static class RecoveryTests
{
    private static readonly string BeforeHash = new('a', 64), AfterHash = new('c', 64);
    private const string OriginalId = "12345678:0000000012345678", StageId = "12345678:0000000087654321";

    // Authored only. This harness never opens production hosts, elevates, or starts a writer.
    public static void Run()
    {
        RecoveryEvidence();
        ProtocolBoundsAndIdentity();
        ReplacementFaultFixtures();
        IdempotencyAndSendBoundary();
        JournalPreflightBounds();
    }

    private static void RecoveryEvidence()
    {
        var before = new ManagedState { Digest = BeforeHash, ManagedDigest = new string('b', 64) };
        var request = new ChangeRequest { Id = Guid.NewGuid(), ExpectedDigest = before.Digest };
        var pending = new PendingWrite { Request = request, Before = before, ExpectedAfterDigest = AfterHash };
        Check.Equal(RecoveryKind.Waiting, Recovery.Classify(pending, before, null, true).Kind);
        Check.Equal(RecoveryKind.Uncertain, Recovery.Classify(pending, before, null, false).Kind);
        Check.Equal(RecoveryKind.Uncertain, Recovery.Classify(pending, null, null, false).Kind);
        var result = new JournalResult
        {
            RequestId = request.Id, OwnerSid = "S-1-5-21-1-2-3-1001", RequestDigest = HostsDocument.Digest(EdgeJson.Serialize(request)),
            Outcome = JournalOutcome.NotWritten, BeforeDigest = BeforeHash, AfterDigest = AfterHash, WriterPid = 123
        };
        Check.Equal(RecoveryKind.NotWritten, Recovery.Classify(pending, before, result, false).Kind);
        var after = new ManagedState { Digest = AfterHash, ManagedDigest = new string('d', 64) };
        result = result with { Outcome = JournalOutcome.Committed, State = after };
        Check.Equal(RecoveryKind.Committed, Recovery.Classify(pending, after, result, false).Kind);
        Check.Equal(RecoveryKind.ChangedAfterCommit, Recovery.Classify(pending, before, result, false).Kind);
        Check.Equal(RecoveryKind.Uncertain, Recovery.Classify(pending, after, result with { RequestId = Guid.NewGuid() }, false).Kind);
        Check.Equal(RecoveryKind.Uncertain, Recovery.Classify(pending, after, result with { Version = 99 }, false).Kind);
        Check.Equal(RecoveryKind.Uncertain, Recovery.Classify(pending, after, result with { BeforeDigest = new string('0', 64) }, false).Kind);
        Check.Equal(RecoveryKind.Uncertain, Recovery.Classify(pending, after, result with { RequestDigest = new string('0', 64) }, false).Kind);
        Check.Equal(RecoveryKind.Uncertain, Recovery.Classify(pending, after, result with { AfterDigest = new string('0', 64) }, false).Kind);
        Check.Equal(RecoveryKind.Uncertain, Recovery.Classify(pending, after, result with { State = before }, false).Kind);
        Check.Equal(RecoveryKind.Uncertain, Recovery.Classify(pending, after, result with { Outcome = (JournalOutcome)99 }, false).Kind);
        Check.Equal(RecoveryKind.Committed, Recovery.Classify(pending, after, result with { Warning = "已写入，DNS 缓存刷新失败" }, false).Kind);
        // Lost receipt is not proof of failure, even when current bytes look correct.
        Check.Equal(RecoveryKind.Uncertain, Recovery.Classify(pending, after, null, false).Kind);
    }

    private static void ProtocolBoundsAndIdentity()
    {
        Check.True(!PipeProtocol.ValidPipeName("../../hosts"));
        Check.True(PipeProtocol.ValidPipeName("EdgeSwitch.Write." + new string('a', 32)));
        Check.True(!PipeProtocol.ValidPipeName("EdgeSwitch.Write." + new string('a', 31)));
        Check.True(!PipeProtocol.ValidPipeName("EdgeSwitch.Write." + new string('a', 32) + "\n"));
        Check.True(!PipeProtocol.ValidNonce(new string('a', 64) + "\n"));
        Check.Throws<UnauthorizedAccessException>(() => PeerIdentityRules.RequireProcess(42, 43, 42, 2, 2, true));
        Check.Throws<UnauthorizedAccessException>(() => PeerIdentityRules.RequireProcess(42, 42, 43, 2, 2, true));
        Check.Throws<UnauthorizedAccessException>(() => PeerIdentityRules.RequireProcess(42, 42, 42, 2, 3, true));
        Check.Throws<UnauthorizedAccessException>(() => PeerIdentityRules.RequireProcess(42, 42, 42, 2, 2, false));
        PeerIdentityRules.RequireProcess(42, 42, 42, 2, 2, true);
        Check.Throws<UnauthorizedAccessException>(() => PipeProtocol.ValidateHello(new PipeHello { Nonce = new string('b', 64) }, new string('a', 64)));
        Check.Throws<UnauthorizedAccessException>(() => PipeProtocol.ValidateHello(new PipeHello { Version = 2, Nonce = new string('a', 64) }, new string('a', 64)));
        Check.Throws<JsonException>(() => ReadHello("{\"version\":1,\"version\":1,\"nonce\":\"" + new string('a', 64) + "\"}"));
        Check.Throws<JsonException>(() => ReadHello("{\"nonce\":\"" + new string('a', 64) + "\"}"));
        Check.Throws<JsonException>(() => ReadHello("{\"version\":1,\"nonce\":\"" + new string('a', 64) + "\",\"command\":\"ignored\"}"));
        Check.Throws<IOException>(() => ReadHello(new string(' ', PipeProtocol.MaximumHelloFrame + 1)));
        Check.Throws<EndOfStreamException>(() => PipeProtocol.ReadAsync<PipeHello>(new MemoryStream([10, 0, 0, 0, 1]), CancellationToken.None).GetAwaiter().GetResult());
        var excessiveRequestHeader = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(excessiveRequestHeader, RequestValidator.MaximumRequestBytes + 1);
        Check.Throws<IOException>(() => PipeProtocol.ReadAsync<ChangeRequest>(new MemoryStream(excessiveRequestHeader), CancellationToken.None).GetAwaiter().GetResult());
        using var unsent = new MemoryStream();
        Check.Throws<InvalidOperationException>(() => PipeProtocol.WriteAsync(unsent, new PipeHello { Nonce = new string('a', 64) }, CancellationToken.None,
            () => throw new InvalidOperationException("evidence expired before send")).GetAwaiter().GetResult());
        Check.Equal(0L, unsent.Length);
        using var cancelled = new CancellationTokenSource(); cancelled.Cancel();
        bool sendBegan = false;
        Check.Throws<OperationCanceledException>(() => PipeProtocol.WriteAsync(unsent, new PipeHello { Nonce = new string('a', 64) }, cancelled.Token,
            () => sendBegan = true).GetAwaiter().GetResult());
        Check.True(!sendBegan); Check.Equal(0L, unsent.Length);
        using var wire = new MemoryStream();
        PipeProtocol.WriteAsync(wire, new PipeHello { Nonce = new string('a', 64) }, CancellationToken.None).GetAwaiter().GetResult();
        wire.Position = 0;
        var hello = PipeProtocol.ReadAsync<PipeHello>(wire, CancellationToken.None).GetAwaiter().GetResult();
        PipeProtocol.ValidateHello(hello, new string('a', 64));
        Check.Equal(1, hello.Version);
        Check.Throws<JsonException>(() => ReadRequest("{\"version\":1,\"id\":\"" + Guid.NewGuid() + "\",\"expectedDigest\":\"" + BeforeHash + "\",\"mappings\":[],\"action\":\"apply\",\"hostsPath\":\"sandbox\"}"));
        Check.Throws<ValidationException>(() => RequestValidator.Validate(new ChangeRequest { Version = 2, ExpectedDigest = BeforeHash }));
        Check.Throws<ValidationException>(() => RequestValidator.Validate(new ChangeRequest { Id = Guid.Empty, ExpectedDigest = BeforeHash }));
    }

    private static PipeHello ReadHello(string json) => PipeProtocol.ReadAsync<PipeHello>(Frame(json), CancellationToken.None).GetAwaiter().GetResult();
    private static ChangeRequest ReadRequest(string json) => PipeProtocol.ReadAsync<ChangeRequest>(Frame(json), CancellationToken.None).GetAwaiter().GetResult();
    private static MemoryStream Frame(string json)
    {
        var bytes = Encoding.UTF8.GetBytes(json); var frame = new byte[4 + bytes.Length];
        BinaryPrimitives.WriteInt32LittleEndian(frame, bytes.Length); bytes.CopyTo(frame, 4);
        return new MemoryStream(frame);
    }

    private static void ReplacementFaultFixtures()
    {
        var expected = new TransactionExpectation(OriginalId, StageId, BeforeHash, AfterHash);
        var original = Present(OriginalId, BeforeHash, security: true, privateAcl: true);
        var replacement = Present(StageId, AfterHash, security: true, privateAcl: true);
        var missing = new TransactionFileEvidence { Presence = EvidencePresence.Missing };
        // All evidence comes from a deterministic in-memory filesystem adapter, never a production path.
        var files = new FaultFiles(original, replacement, missing);
        Check.Equal(JournalOutcome.NotWritten, TransactionReconciler.Inspect(expected, files).Outcome);
        Check.Equal(3, files.Reads);
        // ERROR_UNABLE_TO_MOVE_REPLACEMENT_2: original is renamed, stage remains, target absent.
        files = new FaultFiles(missing, replacement, original);
        Check.Equal(JournalOutcome.Uncertain, TransactionReconciler.Inspect(expected, files).Outcome);
        files = new FaultFiles(replacement, missing, original);
        Check.Equal(JournalOutcome.Committed, TransactionReconciler.Inspect(expected, files).Outcome);
        // Identical bytes with the wrong identity are insufficient (including same-volume re-creation).
        files = new FaultFiles(replacement with { Identity = OriginalId }, missing, original);
        Check.Equal(JournalOutcome.Uncertain, TransactionReconciler.Inspect(expected, files).Outcome);
        files = new FaultFiles(replacement, missing, original with { Digest = new string('e', 64) });
        Check.Equal(JournalOutcome.Uncertain, TransactionReconciler.Inspect(expected, files).Outcome);
        // A correct DACL is insufficient if a NO_READ_UP / integrity label was lost.
        files = new FaultFiles(replacement with { MandatoryLabelMatches = false }, missing, original);
        Check.Equal(JournalOutcome.Uncertain, TransactionReconciler.Inspect(expected, files).Outcome);
        files = new FaultFiles(replacement, missing, original with { MandatoryLabelMatches = false });
        Check.Equal(JournalOutcome.Uncertain, TransactionReconciler.Inspect(expected, files).Outcome);
        files = new FaultFiles(replacement, missing, original with { OriginalMetadataMatches = false });
        Check.Equal(JournalOutcome.Uncertain, TransactionReconciler.Inspect(expected, files).Outcome);
        files = new FaultFiles(replacement, missing, original with { Private = false });
        Check.Equal(JournalOutcome.Uncertain, TransactionReconciler.Inspect(expected, files).Outcome);
        files = new FaultFiles(replacement with { SecurityMatches = false }, missing, original);
        Check.Equal(JournalOutcome.Uncertain, TransactionReconciler.Inspect(expected, files).Outcome);
        files = new FaultFiles(replacement, replacement, original);
        Check.Equal(JournalOutcome.Uncertain, TransactionReconciler.Inspect(expected, files).Outcome);
        files = new FaultFiles(replacement, missing, original) { ThrowSlot = TransactionSlot.Backup };
        var observed = TransactionReconciler.Inspect(expected, files);
        Check.Equal(JournalOutcome.Uncertain, observed.Outcome);
        Check.Equal(EvidencePresence.Unreadable, observed.Layout.Backup.Presence);
        Check.Equal(3, files.Reads);
        files = new FaultFiles(missing, missing, missing);
        Check.Equal(JournalOutcome.Uncertain, TransactionReconciler.Inspect(expected, files).Outcome);
        Check.Equal(JournalOutcome.Uncertain, TransactionReconciler.Inspect(expected with { ReplacementIdentity = "" }, files).Outcome);
        // Protection failure / missing target / receipt write failure must retain layout, never invoke a rollback.
        Check.Equal(WriterStatus.Uncertain, TransactionReconciler.ReceiptStatus(JournalOutcome.Committed, durableReceipt: false));
        Check.Equal(WriterStatus.Committed, TransactionReconciler.ReceiptStatus(JournalOutcome.Committed, durableReceipt: true));
        Check.Equal(WriterStatus.NotWritten, TransactionReconciler.ReceiptStatus(JournalOutcome.NotWritten, durableReceipt: true));
        Check.Equal(WriterStatus.Uncertain, TransactionReconciler.ReceiptStatus(JournalOutcome.NotWritten, durableReceipt: false));
    }

    private static TransactionFileEvidence Present(string identity, string digest, bool security, bool privateAcl) => new()
    { Presence = EvidencePresence.Present, Identity = identity, Digest = digest, SecurityMatches = security, Private = privateAcl, OriginalMetadataMatches = true, MandatoryLabelMatches = true };

    private sealed class FaultFiles(TransactionFileEvidence target, TransactionFileEvidence stage, TransactionFileEvidence backup) : ITransactionEvidenceSource
    {
        public int Reads { get; private set; }
        public TransactionSlot? ThrowSlot { get; init; }
        public TransactionFileEvidence Read(TransactionSlot slot)
        {
            Reads++;
            if (slot == ThrowSlot) throw new IOException("injected file inspection failure");
            return slot switch { TransactionSlot.Target => target, TransactionSlot.Stage => stage, _ => backup };
        }
    }

    private static void JournalPreflightBounds()
    {
        const string security = "O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)", label = "S:(ML;;NWNR;;;ME)";
        // Pure serialization/boundary decisions only; no FileSecurity or Win32 parser is invoked.
        JournalValidation.RequireSnapshotRoundTrip(security, label, security, label);
        Check.Throws<IOException>(() => JournalValidation.RequireSnapshotRoundTrip(security, label, security + " ", label));
        Check.Throws<IOException>(() => JournalValidation.RequireSnapshotRoundTrip(security, label, security, "S:(ML;;NW;;;ME)"));
        Check.Throws<IOException>(() => JournalValidation.RequireSnapshotBounds(null, label));
        Check.Throws<IOException>(() => JournalValidation.RequireSnapshotBounds(security, null));
        Check.Throws<IOException>(() => JournalValidation.RequireSnapshotBounds("", label));
        Check.Throws<IOException>(() => JournalValidation.RequireSnapshotBounds(security + "\0", label));
        Check.Throws<IOException>(() => JournalValidation.RequireSnapshotBounds(security, label + "\0"));
        // Long SID text can exceed the serialized limit despite a smaller native binary SD.
        // Never defer this text-bound failure until restoration after the live DACL is restricted.
        const string ace = "(A;;FR;;;S-1-5-21-1111111111-2222222222-3333333333-1001)";
        var largeSddl = "O:BAG:BAD:P" + string.Concat(Enumerable.Repeat(ace, JournalValidation.MaximumSecuritySnapshotCharacters / ace.Length + 1));
        Check.True(largeSddl.Length > JournalValidation.MaximumSecuritySnapshotCharacters);
        Check.Throws<IOException>(() => JournalValidation.RequireSnapshotBounds(largeSddl, label));
        Check.Throws<IOException>(() => JournalValidation.RequireSnapshotBounds(security, new string('x', JournalValidation.MaximumLabelSnapshotCharacters + 1)));
        // These are length-only fixtures, not claims that the native security parser accepts them.
        JournalValidation.RequireSnapshotBounds(new string('x', JournalValidation.MaximumSecuritySnapshotCharacters), new string('x', JournalValidation.MaximumLabelSnapshotCharacters));
        var fixture = new SerializedSecurityFixture(security, label, "");
        var serialized = JsonSerializer.SerializeToUtf8Bytes(fixture, EdgeJson.Options);
        var decoded = JsonSerializer.Deserialize<SerializedSecurityFixture>(serialized, EdgeJson.Options)!;
        JournalValidation.RequireSnapshotRoundTrip(fixture.OriginalSecurity, fixture.OriginalMandatoryLabel, decoded.OriginalSecurity, decoded.OriginalMandatoryLabel);
        JournalValidation.RequireIntentRoundTrip(serialized, JsonSerializer.SerializeToUtf8Bytes(decoded, EdgeJson.Options));
        Check.Throws<IOException>(() => JournalValidation.RequireIntentRoundTrip(serialized, JsonSerializer.SerializeToUtf8Bytes(decoded with { Padding = "changed" }, EdgeJson.Options)));
        var boundary = JsonSerializer.SerializeToUtf8Bytes(fixture with { Padding = new string('x', JournalValidation.MaximumIntentBytes - serialized.Length) }, EdgeJson.Options);
        Check.Equal(JournalValidation.MaximumIntentBytes, boundary.Length);
        JournalValidation.RequireIntentRoundTrip(boundary, boundary);
        var excessive = JsonSerializer.SerializeToUtf8Bytes(fixture with { Padding = new string('x', JournalValidation.MaximumIntentBytes - serialized.Length + 1) }, EdgeJson.Options);
        Check.Throws<IOException>(() => JournalValidation.RequireIntentBounds(excessive));
        Check.Throws<IOException>(() => JournalValidation.RequireIntentRoundTrip(serialized, excessive));
        Check.Throws<IOException>(() => JournalValidation.RequireIntentBounds([]));
        // JSON escaping is counted in UTF-8 bytes, not the pre-serialization string length.
        var escaped = JsonSerializer.SerializeToUtf8Bytes(fixture with { Padding = new string('<', JournalValidation.MaximumSecuritySnapshotCharacters) }, EdgeJson.Options);
        Check.True(escaped.Length > JournalValidation.MaximumIntentBytes);
        Check.Throws<IOException>(() => JournalValidation.RequireIntentBounds(escaped));
    }

    private sealed record SerializedSecurityFixture(string OriginalSecurity, string OriginalMandatoryLabel, string Padding);

    private static void IdempotencyAndSendBoundary()
    {
        Check.True(TransactionReconciler.CanCreateIntent(directoryExists: false));
        Check.True(!TransactionReconciler.CanCreateIntent(directoryExists: true));
        Check.Equal(WriterStatus.NotWritten, TransmissionEvidence.FailureStatus(requestSendStarted: false, uacCancelled: false));
        Check.Equal(WriterStatus.Cancelled, TransmissionEvidence.FailureStatus(requestSendStarted: false, uacCancelled: true));
        Check.Equal(WriterStatus.Uncertain, TransmissionEvidence.FailureStatus(requestSendStarted: true, uacCancelled: false));
        Check.Equal(WriterStatus.Uncertain, TransmissionEvidence.FailureStatus(requestSendStarted: true, uacCancelled: true));
        // UUID namespace is burned even if intent/receipt was interrupted: no replay based on missing JSON.
        Check.True(!TransactionReconciler.CanCreateIntent(directoryExists: true));
    }
}
