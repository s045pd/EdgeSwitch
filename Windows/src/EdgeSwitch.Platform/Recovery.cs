using EdgeSwitch.Core;

namespace EdgeSwitch.Platform;

public sealed record PendingWrite
{
    public ChangeRequest Request { get; set; } = new();
    public ManagedState Before { get; set; } = new();
    public string ExpectedAfterDigest { get; set; } = "";
    public int? WriterPid { get; set; }
    public DateTimeOffset PreparedAt { get; set; } = DateTimeOffset.UtcNow;
}
public sealed record UndoState
{
    public List<HostMapping> Before { get; set; } = [];
    public string AfterManagedDigest { get; set; } = "";
    public Guid RequestId { get; set; }
}
public enum RecoveryKind { Waiting, Committed, NotWritten, ChangedAfterCommit, Uncertain }
public sealed record RecoveryDecision(RecoveryKind Kind, string Message);

public static class Recovery
{
    public static RecoveryDecision Classify(PendingWrite pending, ManagedState? actual, JournalResult? result, bool writerRunning)
    {
        if (writerRunning) return new(RecoveryKind.Waiting, "系统变更仍在进行，稍后核对");
        var uncertain = new RecoveryDecision(RecoveryKind.Uncertain, "尚无完整可信终态证据。保留待确认记录；不会自动重放或提权。文件访问受限时，请管理员依安全说明核对事务和 ACL");
        try
        {
            var request = RequestValidator.Validate(pending.Request);
            if (!JournalValidation.ValidResult(result) || result!.RequestId != request.Id ||
                result.RequestDigest != HostsDocument.Digest(EdgeJson.Serialize(request)) || result.BeforeDigest != request.ExpectedDigest ||
                result.BeforeDigest != pending.Before.Digest || result.AfterDigest != pending.ExpectedAfterDigest) return uncertain;
            if (result.Outcome == JournalOutcome.Committed)
                return actual?.Digest == result.AfterDigest ? new(RecoveryKind.Committed, "已核对，变更完成" + (result.Warning is null ? "" : "；" + result.Warning)) :
                    new(RecoveryKind.ChangedAfterCommit, "此前变更已完成，其后 hosts 又有变化或不能读取；当前规则以实际读取为准");
            if (result.Outcome == JournalOutcome.NotWritten && actual?.Digest == result.BeforeDigest)
                return new(RecoveryKind.NotWritten, "已核对，此前没有写入，可重新确认后重试");
        }
        catch (Exception) { return uncertain; } // Malformed local pending is not system evidence.
        return uncertain;
    }
}
