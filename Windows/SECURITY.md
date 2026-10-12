# Windows writer security and recovery contract

## Scope and validation status

The normal UI is `asInvoker`. Only a confirmed apply/restore/undo can launch the
one-shot `requireAdministrator` writer. There is no service, scheduled task,
startup repair, arbitrary target-path switch, or script/command interface.

This implementation and disconnected regression fixtures have been authored and
statically reviewed. **Functional tests, UAC, process-token checks, real hosts
operations, crash injection and DNS-cache flush have not been executed by the
developer.** Compiler success does not validate Win32 security or recovery behavior.
The user must perform the separate Windows acceptance checklist before trusting it
for production changes.

The portable unsigned package cannot defend against an attacker who already controls
the same user session and can replace the package, or against a hostile administrator.
It does not claim perfect compare-and-swap against independent administrator edits.

## IPC and identity

- Random one-instance local pipe; remote clients refused; DACL permits only the
  initiating SID, Administrators and SYSTEM. No `CurrentUserOnly` assumption.
- Both ends validate OS-reported peer PID, a live limited-query process handle,
  session and the expected installed sibling image path. The UI validates the
  cached process handle returned by its own `ShellExecuteEx` launch rather than
  trying to reopen another administrator's process; the writer explicitly opens
  its peer with `PROCESS_QUERY_LIMITED_INFORMATION`. No peer-provided path or SID
  establishes trust. No `PROCESS_ALL_ACCESS` reopen is used.
- The UI reads the bounded 256-byte hello **before** named-pipe impersonation,
  verifies protocol version and nonce, then checks the pipe client's identification
  token for elevation/admin membership. It never runs file operations as that token.
- An alternate administrator may approve UAC. The writer first binds the
  OS-reported pipe PID to the expected parent PID and same login session, then
  attempts a limited-query open. If that open is denied, a narrowly scoped
  existing `SeDebugPrivilege` permits only that limited-query retry and is restored
  immediately; the retained handle is then checked for expected absolute sibling
  image, live PID and session before processing any request. Once those checks
  pass, it attempts `TOKEN_QUERY`; a separate scoped debug privilege retry may
  read the original user's token. No token/process DACL is changed; missing
  privileges or failed identity checks abort before request processing. Result access is granted to the verified initiating SID, not to a
  command-line SID or the administrator account selected at the UAC prompt.
- Frames have type-specific size limits, finite lifetimes, required fields,
  duplicate/unknown-field rejection and versioned hello/reply envelopes. The
  writer independently normalizes and validates every request.
- No request bytes sent is provable no-write, even if the child was launched.
  Explicit UAC refusal is `Cancelled`; pre-request failure is `NotWritten`.
  Once the first request-frame write is attempted, disconnect/cancellation is
  `Uncertain` unless a validated response/receipt proves the outcome. No automatic
  replay follows either condition. The UI can revalidate expiring node evidence
  immediately before the first request write.

## File and journal boundary

`hosts` comes only from the native x64 Windows system-directory API. Target and
ancestors must not be reparse points. Open handles bind file ID, link count,
owner/group/DACL, mandatory integrity label and bounded bytes to the same object;
security snapshots use `GetSecurityInfo`, never an earlier path-only ACL read.
`LABEL_SECURITY_INFORMATION` is read with `READ_CONTROL` and assigned only on the
private stage with `WRITE_OWNER`; no `SeSecurityPrivilege` or new privilege is
requested. Supported standard label policies, including `NO_READ_UP`, must survive
exact stage readback before touching the live file, and exact target/backup checks
afterward. Unsupported/ambiguous labels are rejected, not silently dropped. Full
audit-SACL policy is not claimed to be copied or validated by this version. Untrusted write/ownership
permissions, unsupported ACLs, hardlinks, read-only, encrypted, compressed, sparse
or offline target files are refused. No take-ownership or permission weakening is
used to force a transaction through.

The fixed known-folder `ProgramData\\EdgeSwitchWriter` tree rejects unsafe existing
owners/DACLs. Its exclusive admin-owned file lock is verified by handle. Full
stage files, original files and intent records have their **own protected,
admin/SYSTEM-only DACLs**, not just a private parent directory. The per-user result
file contains only necessary digests/identities, managed mappings and bounded
status text. It contains neither the full original document nor its unmanaged
comments/records. The initiating SID has read-only access to its own result file.

Before preparing the stage, captured security and mandatory-label snapshots must
round-trip exactly through the restoration parsers and serializers, with separate
SDDL (65,536 characters) and label (4,096 characters) bounds. A bounded native
binary descriptor alone is not sufficient. The complete UTF-8 JSON intent,
including escaping and metadata, must fit the same 262,144-byte limit used by
recovery and pass its strict decoder. The flushed intent is then read back and
compared byte-for-byte; the writer uses that decoded durable snapshot. Unsupported
or oversized snapshots fail `NotWritten` before any live ACL/content change; they
cannot first fail deterministically during security restoration.

The transaction directory is a permanent UUID-use marker: even a crash before
`intent.json` is complete cannot make that UUID executable again. Mismatched or
missing intent/receipt never authorizes replay.

## Why a short live-ACL transition is necessary

Windows `ReplaceFileW` merges the old DACL into the replacement and renames the
actual old object to the backup name. A private directory alone does **not** hide a
readable file at a known path because ordinary accounts can bypass directory
traverse checks. Copying the old readable DACL onto the stage, or applying a private
DACL to the backup only after replacement, leaves a disclosure/crash window.

Therefore this writer uses the following bounded transition:

1. Create and flush the full replacement with an independent private DACL. Preserve
   the captured owner/group under a narrowly scoped existing `SeRestorePrivilege`,
   then assign and read back the exact captured mandatory integrity label.
2. Persist the immutable intent: canonical request fingerprint, before/after
   digests, original/replacement file IDs, original attributes and original
   owner/group/DACL and mandatory label. Strictly decode, bound and verify durable
   readback of the intent, then persist an uncertain result before changing the live file.
3. Recheck the opened original and current pathname. Persist the protection phase,
   then temporarily restrict the **existing original object's DACL** through its
   verified handle: remove non-trusted allow entries, preserve every deny and the
   existing trusted grants, protect inheritance, and retain owner/group. It adds
   no full-control grant to the live object. The private stage is successfully
   reopened before this transition, to avoid relying on a removed reader-group
   grant. Recheck identity, bytes and protection.
4. Call `ReplaceFileW` with a backup name and **no ignore-ACL/merge flags**. The
   actual displaced old object is retained, not synthesized from the preview.
5. Regardless of the Win32 return value, inspect target/stage/backup. Independently
   harden any remaining artifact; restore the exact original DACL only on a known
   target ID + digest + attributes + mandatory label whose owner/group and current security match
   the captured or temporary-private descriptor. Never restore file contents.
6. Confirm successful target ID, digest, owner/group/DACL/attributes, stage absence,
   and the private backup's original ID/digest/metadata/mandatory label. Only a durable terminal
   receipt confirms commit. A no-change layout similarly requires positive identity,
   digest and security evidence, not merely a Win32 error code.

**Crash risk:** a process/power failure during steps 3–5 can leave the real hosts
file inaccessible to normal users until an administrator verifies and restores
its security descriptor. Partial rename can leave the target missing. These are
explicit `Uncertain` states, not success or definite no-write. The durable intent
and restricted files remain for inspection. The app neither silently repairs this
on startup nor automatically requests UAC. A competing administrator can still
change pathname layout/security between checks; unexpected evidence is preserved
and reported, not overwritten. This is not a filesystem transaction or perfect CAS.

## Manual administrator inspection after an uncertain result

These steps are guidance for a deliberate administrator-controlled recovery, **not
an application auto-repair or an instruction to overwrite hosts with a backup**:

1. Record the request UUID shown by the UI. Preserve its transaction directory,
   `intent.json`, `phase.json`, optional `layout.json`, all files present, and the
   per-initiator result. Do not delete them just to dismiss a pending warning.
2. Confirm the recorded writer is no longer running using process identity, not
   PID alone. Do not run the same request again. If any record has unsafe ACL/owner,
   a reparse point, hardlinks, bad schema or a different request fingerprint, stop.
3. Read metadata/digests by safely opened handles. Compare target, stage and backup
   IDs and SHA-256 against the intent. A missing target, unexpected object ID,
   different digest or an administrator's later edit requires separate review.
   Do not rename or copy `original.hosts` over the current file.
4. Security-only restoration is eligible only when the current fixed system target
   is exactly the recorded original ID + before digest **or** the replacement ID +
   after digest; attributes, owner/group and mandatory label must also match, and its current DACL
   must be the exact captured descriptor or the known temporary-private descriptor.
   Then an administrator may apply only the captured DACL using the same opened
   handle and verify it again. Do not blindly run `icacls /reset`, grant Everyone
   access, take ownership, or use an arbitrary path supplied by a result record.
5. Keep full backup/stage files private. For a missing/unknown target, changed
   security or any ambiguous evidence, preserve everything and obtain explicit
   administrator review of the desired current document before a separate repair.
   There is no guessed automatic rollback in this application.
6. After manual review, use the app's read-only reconciliation. A lost protected
   receipt can legitimately remain uncertain even when bytes appear correct;
   local pending data and a matching digest alone are not proof of execution.

DNS cache flushing runs only after the committed receipt is durable. Its failure
is a separate warning and never downgrades a proven commit into no-write or
triggers a duplicate replacement. Undo/restore operate only on the managed block,
using a fresh full-file digest and explicit confirmation; full backups are never
an undo mechanism.

## Primary references

- [ImpersonateNamedPipeClient: last message read and fail-closed behavior](https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-impersonatenamedpipeclient)
- [OpenProcessToken: limited-query handles and cross-account debug privilege](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-openprocesstoken)
- [AdjustTokenPrivileges: existing privileges and previous-state restoration](https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-adjusttokenprivileges)
- [GetSecurityInfo: handle-bound security descriptors](https://learn.microsoft.com/en-us/windows/win32/api/aclapi/nf-aclapi-getsecurityinfo)
- [SetSecurityInfo: handle-based security changes](https://learn.microsoft.com/en-us/windows/win32/api/aclapi/nf-aclapi-setsecurityinfo)
- [ReplaceFileW: security merging, file IDs and partial rename outcomes](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-replacefilew)
- [Bypass traverse checking: per-file permissions remain decisive](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/bypass-traverse-checking)

- [.NET 10 Process shell launch: retains the returned process handle](https://github.com/dotnet/runtime/blob/v10.0.0/src/libraries/System.Diagnostics.Process/src/System/Diagnostics/Process.Win32.cs)

- [SECURITY_INFORMATION: label-only access rights](https://learn.microsoft.com/en-us/windows/win32/secauthz/security-information)
- [Mandatory Integrity Control: read/write/execute-up policies](https://learn.microsoft.com/en-us/windows/win32/secauthz/mandatory-integrity-control)
