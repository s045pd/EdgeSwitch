using EdgeSwitch.Core;

namespace EdgeSwitch.Platform;

public enum EvidencePresence { Missing, Present, Unreadable }
public enum TransactionSlot { Target, Stage, Backup }
public sealed record TransactionFileEvidence
{
    public EvidencePresence Presence { get; init; } = EvidencePresence.Unreadable;
    public string? Identity { get; init; }
    public string? Digest { get; init; }
    public bool SecurityMatches { get; init; }
    public bool Private { get; init; }
    public bool OriginalMetadataMatches { get; init; }
    public bool MandatoryLabelMatches { get; init; }
    public string? Error { get; init; }
}
public sealed record TransactionLayout(TransactionFileEvidence Target, TransactionFileEvidence Stage, TransactionFileEvidence Backup);
public sealed record TransactionExpectation(string OriginalIdentity, string ReplacementIdentity, string BeforeDigest, string AfterDigest);
public sealed record TransactionReconciliation(JournalOutcome Outcome, TransactionLayout Layout, string Detail);

// A pure evidence source has only three fixed slots, not arbitrary file paths or writer commands.
// Production supplies NativeTransactionFiles; fixtures supply an in-memory filesystem.
public interface ITransactionEvidenceSource { TransactionFileEvidence Read(TransactionSlot slot); }

public static class TransactionReconciler
{
    public static bool CanCreateIntent(bool directoryExists) => !directoryExists;
    public static WriterStatus ReceiptStatus(JournalOutcome outcome, bool durableReceipt) => !durableReceipt ? WriterStatus.Uncertain : outcome switch
    { JournalOutcome.Committed => WriterStatus.Committed, JournalOutcome.NotWritten => WriterStatus.NotWritten, _ => WriterStatus.Uncertain };

    public static TransactionReconciliation Inspect(TransactionExpectation expected, ITransactionEvidenceSource source)
    {
        TransactionFileEvidence Read(TransactionSlot slot)
        {
            try { return source.Read(slot) ?? new() { Error = "缺少文件证据" }; }
            catch (Exception) { return new() { Error = "无法读取文件身份、内容摘要或安全属性" }; }
        }
        var layout = new TransactionLayout(Read(TransactionSlot.Target), Read(TransactionSlot.Stage), Read(TransactionSlot.Backup));
        var invalid = !ValidIdentity(expected.OriginalIdentity) || !ValidIdentity(expected.ReplacementIdentity) || expected.OriginalIdentity == expected.ReplacementIdentity ||
            !RequestValidator.IsDigest(expected.BeforeDigest) || !RequestValidator.IsDigest(expected.AfterDigest);
        if (!invalid && Matches(layout.Target, expected.ReplacementIdentity, expected.AfterDigest) && layout.Target.SecurityMatches && layout.Target.MandatoryLabelMatches &&
            layout.Stage.Presence == EvidencePresence.Missing && Matches(layout.Backup, expected.OriginalIdentity, expected.BeforeDigest) && layout.Backup.Private && layout.Backup.OriginalMetadataMatches && layout.Backup.MandatoryLabelMatches)
            return new(JournalOutcome.Committed, layout, "目标、实际旧文件备份及安全属性均已按意图核对");
        if (!invalid && Matches(layout.Target, expected.OriginalIdentity, expected.BeforeDigest) && layout.Target.SecurityMatches && layout.Target.MandatoryLabelMatches &&
            Matches(layout.Stage, expected.ReplacementIdentity, expected.AfterDigest) && layout.Stage.Private && layout.Stage.OriginalMetadataMatches && layout.Stage.MandatoryLabelMatches && layout.Backup.Presence == EvidencePresence.Missing)
            return new(JournalOutcome.NotWritten, layout, "原目标身份／摘要／安全属性未变，替换文件仍独立存在，未发生替换");
        return new(JournalOutcome.Uncertain, layout, "目标、替换文件或备份布局无法证明终态；保留全部文件和意图，未自动回滚。hosts 访问权限可能仍受限，需要管理员按安全说明核对");
    }

    internal static bool Matches(TransactionFileEvidence evidence, string identity, string digest) => evidence.Presence == EvidencePresence.Present &&
        ValidIdentity(evidence.Identity) && RequestValidator.IsDigest(evidence.Digest) && evidence.Identity == identity && evidence.Digest == digest;
    public static bool ValidIdentity(string? value) => value is { Length: 25 } && value[8] == ':' &&
        value.Where((_, index) => index != 8).All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f');
}
