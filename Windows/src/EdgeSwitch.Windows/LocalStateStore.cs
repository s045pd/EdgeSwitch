using EdgeSwitch.Core;
using EdgeSwitch.Platform;

namespace EdgeSwitch.Windows;

internal sealed record LocalState
{
    public int Version { get; set; } = 1;
    public DnsSelection Dns { get; set; } = DnsSelection.Automatic;
    public Guid? SelectedId { get; set; }
    public PendingWrite? Pending { get; set; }
    public UndoState? Undo { get; set; }
}

internal sealed class LocalStateStore(string directory)
{
    private string PathName => Path.Combine(directory, "windows-state-v1.json");
    public LocalState Load()
    {
        if (!File.Exists(PathName)) return new();
        using var input = new FileStream(PathName, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (input.Length > 1_048_576) throw new IOException("本地事务记录超过上限，原文件已保留");
        using var buffer = new MemoryStream(); input.CopyTo(buffer); var bytes = buffer.ToArray();
        if (bytes.Length > 1_048_576) throw new IOException("本地事务记录超过上限，原文件已保留");
        var state = EdgeJson.Deserialize<LocalState>(bytes);
        if (state.Version != 1 || !Enum.IsDefined(state.Dns)) throw new IOException("本地事务记录版本无效");
        if (state.Pending is { } pending)
        {
            RequestValidator.Validate(pending.Request);
            HostsDocument.ValidateMappings(pending.Before.Mappings);
            if (!RequestValidator.IsDigest(pending.ExpectedAfterDigest)) throw new IOException("本地事务记录无效");
        }
        if (state.Undo is { } undo)
        { HostsDocument.ValidateMappings(undo.Before); if (!RequestValidator.IsDigest(undo.AfterManagedDigest)) throw new IOException("撤销记录无效"); }
        return state;
    }
    public void Save(LocalState state)
    {
        Directory.CreateDirectory(directory);
        var bytes = EdgeJson.Serialize(state);
        if (bytes.Length > 1_048_576) throw new IOException("本地事务记录超过上限");
        var temp = PathName + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try { using (var stream = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None)) { stream.Write(bytes); stream.Flush(true); } File.Move(temp, PathName, true); }
        finally { if (File.Exists(temp)) File.Delete(temp); }
    }
    public void ArchiveResolved(PendingWrite prior, Guid resolvingRequest)
    {
        // Retain evidence when an explicit new restore supersedes an uncertain transaction.
        var path = Path.Combine(directory, $"resolved-{prior.Request.Id:N}-by-{resolvingRequest:N}.json");
        using var stream = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        stream.Write(EdgeJson.Serialize(prior)); stream.Flush(true);
    }
}
