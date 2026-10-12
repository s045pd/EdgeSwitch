using System.ComponentModel;
using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Serialization;
using EdgeSwitch.Core;

namespace EdgeSwitch.Platform;

public enum JournalOutcome { Uncertain, Committed, NotWritten }
public sealed record JournalResult
{
    [JsonRequired] public int Version { get; set; } = 1;
    [JsonRequired] public Guid RequestId { get; set; }
    [JsonRequired] public string OwnerSid { get; set; } = "";
    [JsonRequired] public string RequestDigest { get; set; } = "";
    [JsonRequired] public JournalOutcome Outcome { get; set; }
    [JsonRequired] public string BeforeDigest { get; set; } = "";
    [JsonRequired] public string AfterDigest { get; set; } = "";
    public ManagedState? State { get; set; }
    public string? Warning { get; set; }
    public string? Detail { get; set; }
    public TransactionLayout? Layout { get; set; }
    [JsonRequired] public int WriterPid { get; set; }
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
}

internal sealed record JournalIntent
{
    [JsonRequired] public int Version { get; set; } = 1;
    [JsonRequired] public ChangeRequest Request { get; set; } = new();
    [JsonRequired] public string RequestDigest { get; set; } = "";
    [JsonRequired] public string OwnerSid { get; set; } = "";
    [JsonRequired] public string BeforeDigest { get; set; } = "";
    [JsonRequired] public string AfterDigest { get; set; } = "";
    [JsonRequired] public string OriginalIdentity { get; set; } = "";
    [JsonRequired] public string ReplacementIdentity { get; set; } = "";
    [JsonRequired] public string OriginalSecurity { get; set; } = "";
    [JsonRequired] public string OriginalMandatoryLabel { get; set; } = "";
    [JsonRequired] public uint OriginalAttributes { get; set; }
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    [JsonIgnore] public TransactionExpectation Expectation => new(OriginalIdentity, ReplacementIdentity, BeforeDigest, AfterDigest);
}

public static class JournalValidation
{
    public const int MaximumIntentBytes = 262_144;
    public const int MaximumSecuritySnapshotCharacters = 65_536;
    public const int MaximumLabelSnapshotCharacters = 4096;

    // Pure preflight guards, shared by the native snapshot reader and the durable-intent
    // writer/reader. A bounded binary descriptor does not imply bounded SDDL or JSON.
    public static void RequireSnapshotBounds(string? security, string? mandatoryLabel)
    {
        if (security is null || security.Length is 0 or > MaximumSecuritySnapshotCharacters || security.Contains('\0') ||
            mandatoryLabel is null || mandatoryLabel.Length > MaximumLabelSnapshotCharacters || mandatoryLabel.Contains('\0'))
            throw new IOException("安全属性快照超过恢复上限或包含无效字符");
    }
    public static void RequireSnapshotRoundTrip(string security, string mandatoryLabel, string restoredSecurity, string restoredLabel)
    {
        RequireSnapshotBounds(security, mandatoryLabel); RequireSnapshotBounds(restoredSecurity, restoredLabel);
        if (!string.Equals(security, restoredSecurity, StringComparison.Ordinal) || !string.Equals(mandatoryLabel, restoredLabel, StringComparison.Ordinal))
            throw new IOException("安全属性快照不能无损回读");
    }
    public static void RequireIntentBounds(ReadOnlySpan<byte> serialized)
    {
        if (serialized.Length is 0 or > MaximumIntentBytes) throw new IOException("序列化事务意图超过恢复读取上限");
    }
    public static void RequireIntentRoundTrip(ReadOnlySpan<byte> serialized, ReadOnlySpan<byte> restored)
    {
        RequireIntentBounds(serialized); RequireIntentBounds(restored);
        if (!serialized.SequenceEqual(restored)) throw new IOException("事务意图持久化／回读不一致");
    }

    public static bool ValidState(ManagedState? state)
    {
        if (state is null || !RequestValidator.IsDigest(state.Digest) || !RequestValidator.IsDigest(state.ManagedDigest) || state.Mappings is null) return false;
        try { HostsDocument.ValidateMappings(state.Mappings); return true; } catch { return false; }
    }
    public static bool ValidResult(JournalResult? result) => result is not null && result.Version == 1 && result.RequestId != Guid.Empty &&
        result.OwnerSid is { Length: > 4 and <= 184 } && result.OwnerSid.StartsWith("S-1-", StringComparison.Ordinal) &&
        RequestValidator.IsDigest(result.RequestDigest) && RequestValidator.IsDigest(result.BeforeDigest) && RequestValidator.IsDigest(result.AfterDigest) &&
        Enum.IsDefined(result.Outcome) && result.WriterPid > 0 && result.Detail?.Length is not > 1000 && result.Warning?.Length is not > 1000 &&
        (result.Outcome != JournalOutcome.Committed || ValidState(result.State) && result.State!.Digest == result.AfterDigest);
}

public static class TransactionJournal
{
    internal static readonly JsonSerializerOptions JournalOptions = new(EdgeJson.Options) { UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, AllowDuplicateProperties = false, MaxDepth = 24 };
    // Windows known folder, not caller-supplied environment variables or IPC paths.
    internal static string Root => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "EdgeSwitchWriter");
    private const string ReadableRoot = "O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x1200a9;;;BU)";
    internal static string TransactionDirectory(Guid id) => Path.Combine(Root, "Transactions", id.ToString("N"));
    private static string ResultDirectory(string sid) => Path.Combine(Root, "Results", new SecurityIdentifier(sid).Value);
    private static string ResultPath(string sid, Guid id) => Path.Combine(ResultDirectory(sid), id.ToString("N") + ".json");
    internal static bool HasTransaction(Guid id) => Directory.Exists(TransactionDirectory(id));

    internal static FileStream AcquireWriterLock()
    {
        FileSafety.CreateDirectorySecure(Root, ReadableRoot);
        FileSafety.CreateDirectorySecure(Path.Combine(Root, "Transactions"));
        FileSafety.CreateDirectorySecure(Path.Combine(Root, "Results"), ReadableRoot);
        var path = Path.Combine(Root, "writer.lock");
        if (!File.Exists(path))
        {
            try { FileSafety.WriteNew(path, []); }
            catch (Win32Exception ex) when (ex.NativeErrorCode is 80 or 183) { }
        }
        FileSafety.NoReparseAncestors(path);
        var handle = NativeMethods.CreateFile(path, NativeMethods.GenericRead | NativeMethods.GenericWrite | NativeMethods.ReadControl, 0, 0, 3, NativeMethods.OpenReparsePoint, 0);
        if (handle.IsInvalid) { handle.Dispose(); throw new IOException("另一个系统变更正在进行，或写入锁无法安全打开；请稍后核对"); }
        try
        {
            if (!NativeMethods.GetFileInformationByHandle(handle, out var info) || info.Links != 1 || (info.Attributes & (0x400u | 0x10u)) != 0)
                throw new IOException("写入锁身份不安全");
            FileSafety.RequirePrivate(FileSafety.SecurityByHandle(handle));
            return new FileStream(handle, FileAccess.ReadWrite);
        }
        catch { handle.Dispose(); throw; }
    }

    internal static void Begin(Guid id)
    {
        if (id == Guid.Empty || !TransactionReconciler.CanCreateIntent(HasTransaction(id))) throw new IOException("此请求 ID 已存在，禁止重放");
        // The directory itself is a never-reused tombstone, even if intent creation crashes.
        FileSafety.CreateDirectorySecure(TransactionDirectory(id), mustBeNew: true);
    }
    internal static JournalIntent CreateIntent(JournalIntent intent)
    {
        // Validate the exact serialized representation through the SAME bounded decoder
        // used by recovery before publishing evidence or allowing any live ACL transition.
        FileSafety.ValidateSnapshots(intent.OriginalSecurity, intent.OriginalMandatoryLabel);
        var bytes = JsonSerializer.SerializeToUtf8Bytes(intent, JournalOptions);
        _ = DecodeIntent(bytes, intent.Request.Id); // Includes exact security/label parse-and-serialize round trips.
        var directory = TransactionDirectory(intent.Request.Id);
        FileSafety.CheckDirectory(directory, true);
        var path = Path.Combine(directory, "intent.json");
        FileSafety.WriteNew(path, bytes);
        var persisted = FileSafety.ReadPrivate(path, JournalValidation.MaximumIntentBytes);
        JournalValidation.RequireIntentRoundTrip(bytes, persisted);
        return DecodeIntent(persisted, intent.Request.Id); // Subsequent restoration uses the verified durable snapshot.
    }
    internal static JournalIntent? ReadIntent(Guid id)
    {
        var path = Path.Combine(TransactionDirectory(id), "intent.json");
        if (!File.Exists(path)) return null;
        FileSafety.CheckDirectory(TransactionDirectory(id), true);
        return DecodeIntent(FileSafety.ReadPrivate(path, JournalValidation.MaximumIntentBytes), id);
    }
    private static JournalIntent DecodeIntent(ReadOnlySpan<byte> bytes, Guid id)
    {
        JournalValidation.RequireIntentBounds(bytes);
        var intent = JsonSerializer.Deserialize<JournalIntent>(bytes, JournalOptions) ?? throw new IOException("空事务意图");
        var request = RequestValidator.Validate(intent.Request);
        if (intent.Version != 1 || request.Id != id || intent.RequestDigest != HostsDocument.Digest(EdgeJson.Serialize(request)) ||
            intent.BeforeDigest != request.ExpectedDigest || !RequestValidator.IsDigest(intent.AfterDigest) ||
            !TransactionReconciler.ValidIdentity(intent.OriginalIdentity) || !TransactionReconciler.ValidIdentity(intent.ReplacementIdentity) || intent.OriginalIdentity == intent.ReplacementIdentity)
            throw new IOException("事务记录不合法，已保留原证据");
        _ = new SecurityIdentifier(intent.OwnerSid);
        FileSafety.ValidateSnapshots(intent.OriginalSecurity, intent.OriginalMandatoryLabel);
        return intent;
    }
    internal static void SavePhase(Guid id, string phase)
    {
        FileSafety.AtomicWrite(Path.Combine(TransactionDirectory(id), "phase.json"), JsonSerializer.SerializeToUtf8Bytes(new
        { version = 1, requestId = id, phase, writtenAt = DateTimeOffset.UtcNow, note = "中断后 hosts ACL 可能仍为管理员专用；禁止盲目重放或恢复完整备份" }, JournalOptions));
    }
    internal static void SaveLayout(Guid id, TransactionLayout layout) => FileSafety.AtomicWrite(
        Path.Combine(TransactionDirectory(id), "layout.json"), JsonSerializer.SerializeToUtf8Bytes(layout, JournalOptions));

    internal static void SaveResult(JournalResult result)
    {
        if (!JournalValidation.ValidResult(result)) throw new IOException("拒绝保存不完整终态证据");
        var sid = new SecurityIdentifier(result.OwnerSid).Value;
        var directorySddl = $"O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x1200a9;;;{sid})";
        var fileSddl = $"O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;{sid})";
        FileSafety.CreateDirectorySecure(ResultDirectory(sid), directorySddl);
        FileSafety.AtomicWrite(ResultPath(sid, result.RequestId), JsonSerializer.SerializeToUtf8Bytes(result, JournalOptions), fileSddl);
    }

    public static JournalResult? ReadResult(Guid id)
    {
        using var identity = WindowsIdentity.GetCurrent();
        var sid = identity.User?.Value ?? throw new UnauthorizedAccessException("无法读取当前用户身份");
        return ReadResultFor(sid, id);
    }
    internal static JournalResult? ReadResultFor(string sid, Guid id)
    {
        var path = ResultPath(sid, id);
        if (!File.Exists(path)) return null;
        FileSafety.CheckDirectory(Root); FileSafety.CheckDirectory(Path.Combine(Root, "Results")); FileSafety.CheckDirectory(ResultDirectory(sid));
        var result = JsonSerializer.Deserialize<JournalResult>(FileSafety.ReadBounded(path, 262_144), JournalOptions);
        if (!JournalValidation.ValidResult(result) || result!.RequestId != id || result.OwnerSid != sid)
            throw new IOException("系统事务回执不合法，不能据此清理待确认状态");
        return result;
    }
}
