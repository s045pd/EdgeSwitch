using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using EdgeSwitch.Core;

namespace EdgeSwitch.Platform;

public static class HostsWriter
{
    public static WriterResult Commit(ChangeRequest input, string verifiedInitiatorSid)
    {
        bool executing = false;
        try
        {
            if (!ProcessIdentity.IsElevated()) throw new UnauthorizedAccessException("仅已授权的一次性写入程序可提交");
            var request = RequestValidator.Validate(input);
            var sid = new SecurityIdentifier(verifiedInitiatorSid).Value;
            using var gate = TransactionJournal.AcquireWriterLock();
            executing = true;
            return CommitLocked(request, sid); // The gate covers error reconciliation as well as ReplaceFileW.
        }
        catch (Exception ex) { return new() { Status = executing ? WriterStatus.Uncertain : WriterStatus.NotWritten, Error = SafeError(ex) }; }
    }

    private static WriterResult CommitLocked(ChangeRequest request, string sid)
    {
        var requestDigest = HostsDocument.Digest(EdgeJson.Serialize(request));
        if (TransactionJournal.HasTransaction(request.Id))
        {
            try
            {
                var previous = TransactionJournal.ReadIntent(request.Id);
                if (previous is null || previous.RequestDigest != requestDigest || previous.OwnerSid != sid)
                    return Uncertain("请求 ID 已被保留，原意图缺失或不匹配；不会重新执行或删除证据");
                var saved = TransactionJournal.ReadResultFor(sid, request.Id);
                return saved is not null && saved.RequestDigest == requestDigest ? ToResponse(saved)
                    : Uncertain("已有意图但无可信终态回执；不会重放请求");
            }
            catch (Exception ex) { return Uncertain("现有事务证据无法安全读取；禁止重放。" + SafeError(ex)); }
        }

        JournalIntent? intent = null;
        JournalResult? result = null;
        bool securityTransitionStarted = false;
        LockedHosts? original = null;
        try
        {
            TransactionJournal.Begin(request.Id); // Empty directory is still a durable never-reuse marker.
            original = SystemHosts.OpenForTransaction(securityWrite: true);
            var originalSecuritySnapshot = FileSafety.Fingerprint(original.Security);
            // A small binary descriptor may expand beyond the recovery SDDL/JSON bounds.
            // Prove exact restoration parsing/serialization before even preparing the stage,
            // and before securityTransitionStarted can become true.
            FileSafety.ValidateSnapshots(originalSecuritySnapshot, original.MandatoryLabel);
            var document = new HostsDocument(original.Bytes);
            var preview = document.Preview(request);
            var afterBytes = document.Replace(preview.After);
            var afterState = new HostsDocument(afterBytes).State;
            var directory = TransactionJournal.TransactionDirectory(request.Id);
            var stage = Path.Combine(directory, "replacement.hosts");
            var backup = Path.Combine(directory, "original.hosts");
            FileSafety.WriteNew(stage, afterBytes); // Admin-only from its FIRST byte, including failed writes.
            NativeMethods.FileInfo stageInfo;
            using (var staged = FileSafety.OpenCheckedFile(stage, true, out stageInfo, out _, attributeWrite: true, ownerWrite: true))
            {
                if (stageInfo.Volume != original.Info.Volume) throw new IOException("事务文件与 hosts 不在同一卷；没有写入");
                var stageSecurity = FileSafety.PrivateWithOwner(original.Security);
                using (new PrivilegeScope("SeRestorePrivilege"))
                    FileSafety.SetSecurity(staged.SafeFileHandle, stageSecurity, ownerAndGroup: true);
                FileSafety.RequirePrivate(FileSafety.SecurityByHandle(staged.SafeFileHandle));
                FileSafety.SetMandatoryLabel(staged.SafeFileHandle, original.MandatoryLabel);
                FileSafety.SetAttributes(staged.SafeFileHandle, original.Info.Attributes);
                if (HostsDocument.Digest(FileSafety.ReadStream(staged, 1_048_576)) != afterState.Digest)
                    throw new IOException("安全替换文件回读不一致");
            } // ReplaceFileW requires the replacement to have no other open handles.
            // Restricting a DACL must not rely on rights that the old file granted through a
            // removed reader group. Prove this token can reopen the private stage BEFORE
            // applying the same restrictive descriptor to the live original.
            using (var reopened = FileSafety.OpenCheckedFile(stage, true, out var reopenedInfo, out var reopenedSecurity))
                if (reopenedInfo.Identity != stageInfo.Identity || !FileSafety.MatchesPrivateSecurity(reopenedSecurity, original.Security) ||
                    FileSafety.MandatoryLabelByHandle(reopened.SafeFileHandle) != original.MandatoryLabel)
                    throw new IOException("独立私有阶段文件的身份／权限无法核验；没有修改 hosts");

            intent = new JournalIntent
            {
                Request = request, RequestDigest = requestDigest, OwnerSid = sid,
                BeforeDigest = document.State.Digest, AfterDigest = afterState.Digest,
                OriginalIdentity = original.Info.Identity, ReplacementIdentity = stageInfo.Identity,
                OriginalSecurity = originalSecuritySnapshot, OriginalAttributes = original.Info.Attributes, OriginalMandatoryLabel = original.MandatoryLabel
            };
            intent = TransactionJournal.CreateIntent(intent); // Bounded, parsed and durable-readback-verified before ANY target mutation.
            result = new JournalResult
            {
                RequestId = request.Id, RequestDigest = requestDigest, OwnerSid = sid, Outcome = JournalOutcome.Uncertain,
                BeforeDigest = intent.BeforeDigest, AfterDigest = intent.AfterDigest, WriterPid = Environment.ProcessId,
                Detail = "事务已准备；若进程中断，hosts 可能保持临时管理员专用 ACL，需按意图和文件身份核对"
            };
            TransactionJournal.SaveResult(result);

            RequireOriginal(original, intent, privateAcl: false);
            if (intent.BeforeDigest == intent.AfterDigest)
            {
                result.Outcome = JournalOutcome.Committed; result.State = afterState; result.Detail = "已核对，无需修改内容或安全属性";
                return SaveTerminal(result, flushDns: false);
            }

            // A readable old DACL on a backup would leak contents through a known path despite
            // the parent ACL (SeChangeNotifyPrivilege). Tighten the actual old object BEFORE it
            // can move. The stage never receives the readable DACL before it is verified as hosts.
            TransactionJournal.SavePhase(request.Id, "protecting-original");
            securityTransitionStarted = true; // Set before the first security call: failures may be partial.
            FileSafety.MakePrivate(original.Stream.SafeFileHandle);
            RequireOriginal(original, intent, privateAcl: true);
            TransactionJournal.SavePhase(request.Id, "replace-started");
            var replaced = NativeMethods.ReplaceFile(SystemHosts.PathName, stage, backup, 0, 0, 0);
            var error = replaced ? 0 : Marshal.GetLastWin32Error();
            // Success AND failure use actual names/identities/digests. Error codes are not a transaction log.
            return Reconcile(intent, result, error == 0 ? null : $"ReplaceFileW 返回 {error}");
        }
        catch (Exception ex)
        {
            if (securityTransitionStarted && intent is not null && result is not null)
            {
                try { return Reconcile(intent, result, SafeError(ex)); }
                catch (Exception reconciliationError)
                {
                    result.Outcome = JournalOutcome.Uncertain; result.State = null;
                    result.Detail = "不能完整核对替换和安全属性；hosts 访问权限可能仍受限。保留意图、目标、阶段文件及备份，需管理员人工核对。" + SafeError(reconciliationError);
                    result.Detail = Limit(result.Detail);
                    try { TransactionJournal.SaveResult(result); } catch { }
                    return Uncertain(result.Detail);
                }
            }
            // Before any target-security transition, no content replacement can have occurred.
            if (result is not null)
            {
                result.Outcome = JournalOutcome.NotWritten; result.State = null; result.Detail = SafeError(ex);
                try { TransactionJournal.SaveResult(result); } catch { }
            }
            return new() { Status = WriterStatus.NotWritten, Error = SafeError(ex) };
        }
        finally { original?.Dispose(); }
    }

    private static void RequireOriginal(LockedHosts held, JournalIntent intent, bool privateAcl)
    {
        if (!NativeMethods.GetFileInformationByHandle(held.Stream.SafeFileHandle, out var heldInfo) || heldInfo.Links != 1 || heldInfo.Identity != intent.OriginalIdentity ||
            HostsDocument.Digest(FileSafety.ReadStream(held.Stream, 1_048_576)) != intent.BeforeDigest)
            throw new IOException("已打开的 hosts 在准备期间发生变化；未替换内容");
        using var current = SystemHosts.OpenForTransaction();
        if (current.Info.Identity != intent.OriginalIdentity || HostsDocument.Digest(current.Bytes) != intent.BeforeDigest || current.Info.Attributes != intent.OriginalAttributes || current.MandatoryLabel != intent.OriginalMandatoryLabel)
            throw new IOException("hosts 路径身份或内容发生外部变化；未覆盖");
        if (privateAcl && !FileSafety.MatchesPrivateSecurity(current.Security, held.Security))
            throw new IOException("临时保护期间 hosts 安全属性发生外部变化；未覆盖");
        if (!privateAcl && FileSafety.Fingerprint(current.Security) != intent.OriginalSecurity)
            throw new IOException("hosts 所有者／DACL 在准备期间发生外部变化；未覆盖");
    }

    private static WriterResult Reconcile(JournalIntent intent, JournalResult result, string? cause)
    {
        var files = new NativeTransactionFiles(intent);
        // There is no content rollback. Only independent artifact tightening and exact target
        // security restoration are attempted, including ERROR_UNABLE_TO_MOVE_REPLACEMENT_2.
        var securityNote = files.ProtectArtifactsAndRestoreKnownTarget();
        var observed = TransactionReconciler.Inspect(intent.Expectation, files);
        result.Layout = observed.Layout; result.Outcome = observed.Outcome; result.State = null;
        result.Detail = Limit(string.Join("；", new[] { cause, securityNote, observed.Detail }.Where(x => !string.IsNullOrEmpty(x))));
        if (observed.Outcome == JournalOutcome.Committed)
        {
            // Readback for receipt must still match the identity/digest after layout inspection.
            using var actual = SystemHosts.OpenForTransaction();
            if (actual.Info.Identity != intent.ReplacementIdentity || HostsDocument.Digest(actual.Bytes) != intent.AfterDigest ||
                FileSafety.Fingerprint(actual.Security) != intent.OriginalSecurity || actual.Info.Attributes != intent.OriginalAttributes || actual.MandatoryLabel != intent.OriginalMandatoryLabel)
            { result.Outcome = JournalOutcome.Uncertain; result.Detail = "布局核验后目标又发生变化；保留全部证据，请人工核对"; }
            else result.State = new HostsDocument(actual.Bytes).State;
        }
        try { TransactionJournal.SaveLayout(intent.Request.Id, observed.Layout); }
        catch { result.Detail = Limit(result.Detail + "；独立布局快照未能持久保存，终态回执仍携带本次观察"); }
        return SaveTerminal(result, flushDns: result.Outcome == JournalOutcome.Committed);
    }

    private static WriterResult SaveTerminal(JournalResult result, bool flushDns)
    {
        try { TransactionJournal.SaveResult(result); }
        catch (Exception ex)
        {
            // A verified in-memory result is not a durable receipt; keep the existing uncertain
            // receipt/intent and do NOT label a possibly committed replacement NotWritten.
            return Uncertain("已完成文件核对，但终态回执未持久保存；保留证据，请人工核对。" + SafeError(ex));
        }
        if (flushDns)
        {
            try { if (!NativeMethods.DnsFlushResolverCache()) result.Warning = "已写入，系统 DNS 缓存刷新失败；请重连客户端"; }
            catch { result.Warning = "已写入，系统 DNS 缓存刷新不可用；请重连客户端"; }
            if (result.Warning is not null)
            {
                try { TransactionJournal.SaveResult(result); }
                catch { result.Warning += "（缓存警告未能持久保存，已提交回执仍有效）"; }
            }
        }
        return ToResponse(result);
    }

    internal static string SafeError(Exception ex) => Limit(ex is UnauthorizedAccessException
        ? "系统拒绝访问或安全属性不符合要求；没有降低文件保护。" + ex.Message : ex.Message);
    private static string Limit(string text) => text.Length <= 900 ? text : text[..900];
    private static WriterResult Uncertain(string error) => new() { Status = WriterStatus.Uncertain, Error = Limit(error) };
    private static WriterResult ToResponse(JournalResult result) => result.Outcome switch
    {
        JournalOutcome.Committed when result.State is not null => new() { Status = WriterStatus.Committed, Receipt = new() { Id = result.RequestId, State = result.State, Written = result.BeforeDigest != result.AfterDigest, ReadbackVerified = true, Warning = result.Warning } },
        JournalOutcome.NotWritten => new() { Status = WriterStatus.NotWritten, Error = result.Detail ?? "本次没有写入" },
        _ => Uncertain(result.Detail ?? "系统结果尚未确认，请先核对；不会自动重试写入")
    };
}

internal sealed class NativeTransactionFiles(JournalIntent intent) : ITransactionEvidenceSource
{
    private string DirectoryPath => TransactionJournal.TransactionDirectory(intent.Request.Id);
    private string PathFor(TransactionSlot slot) => slot switch
    { TransactionSlot.Target => SystemHosts.PathName, TransactionSlot.Stage => Path.Combine(DirectoryPath, "replacement.hosts"), _ => Path.Combine(DirectoryPath, "original.hosts") };

    public TransactionFileEvidence Read(TransactionSlot slot)
    {
        FileSafety.CheckDirectory(DirectoryPath, true);
        try
        {
            using var stream = FileSafety.OpenCheckedFile(PathFor(slot), false, out var info, out var security);
            return new()
            {
                Presence = EvidencePresence.Present, Identity = info.Identity, Digest = HostsDocument.Digest(FileSafety.ReadStream(stream, 1_048_576)),
                Private = FileSafety.IsPrivate(security), SecurityMatches = info.Attributes == intent.OriginalAttributes && FileSafety.Fingerprint(security) == intent.OriginalSecurity,
                OriginalMetadataMatches = info.Attributes == intent.OriginalAttributes && FileSafety.MatchesPrivateSecurity(security, FileSafety.FromSnapshot(intent.OriginalSecurity)),
                MandatoryLabelMatches = FileSafety.MandatoryLabelByHandle(stream.SafeFileHandle) == intent.OriginalMandatoryLabel
            };
        }
        catch (Exception ex) when (IsMissingFile(ex)) { return new() { Presence = EvidencePresence.Missing }; }
    }

    internal string? ProtectArtifactsAndRestoreKnownTarget()
    {
        var warnings = new List<string>();
        foreach (var slot in new[] { TransactionSlot.Stage, TransactionSlot.Backup })
        {
            try
            {
                FileSafety.CheckDirectory(DirectoryPath, true);
                using var artifact = FileSafety.OpenCheckedFile(PathFor(slot), true, out _, out var security);
                if (!FileSafety.IsPrivate(security)) FileSafety.MakePrivate(artifact.SafeFileHandle);
            }
            catch (Exception ex) when (IsMissingFile(ex)) { }
            catch { warnings.Add(slot == TransactionSlot.Backup ? "实际旧文件备份的独立 ACL 无法核验" : "阶段文件的独立 ACL 无法核验"); }
        }
        try
        {
            using var target = SystemHosts.OpenForTransaction(securityWrite: true);
            var digest = HostsDocument.Digest(target.Bytes);
            bool expectedObject = target.Info.Identity == intent.OriginalIdentity && digest == intent.BeforeDigest ||
                target.Info.Identity == intent.ReplacementIdentity && digest == intent.AfterDigest;
            var originalSecurity = FileSafety.FromSnapshot(intent.OriginalSecurity);
            var actualSecurity = FileSafety.Fingerprint(target.Security);
            if (!expectedObject || target.Info.Attributes != intent.OriginalAttributes || target.MandatoryLabel != intent.OriginalMandatoryLabel ||
                actualSecurity != intent.OriginalSecurity && !FileSafety.MatchesPrivateSecurity(target.Security, originalSecurity))
                warnings.Add("目标身份／摘要或 ACL 存在外部变化，未擅自恢复其安全属性");
            else if (actualSecurity != intent.OriginalSecurity)
            {
                // Restore ONLY the saved DACL on an exact known object; owner/group already match.
                // No broad take-ownership, no writes from backup, no arbitrary-path repair API.
                FileSafety.SetSecurity(target.Stream.SafeFileHandle, originalSecurity, ownerAndGroup: false);
                if (FileSafety.Fingerprint(FileSafety.SecurityByHandle(target.Stream.SafeFileHandle)) != intent.OriginalSecurity)
                    throw new IOException("DACL 恢复回读不一致");
            }
        }
        catch { warnings.Add("无法恢复已核验目标的原安全属性，hosts 访问权限可能仍受限"); }
        return warnings.Count == 0 ? null : string.Join("；", warnings);
    }
    private static bool IsMissingFile(Exception ex) => ex is FileNotFoundException || ex is System.ComponentModel.Win32Exception { NativeErrorCode: 2 };
}
