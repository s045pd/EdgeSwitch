# EdgeSwitch.Core contracts

Pure .NET 10 C#, namespace `EdgeSwitch.Core`, no NuGet dependencies. DTOs are mutable
sealed records with PascalCase properties and parameterless/convenience constructors.
Mutation-producing operations below return deep snapshots and do not modify inputs.

## Serialization and errors

- `EdgeJson.Options`: shared camelCase `JsonSerializerOptions`, string-only camelCase
  enums, omitted nulls, case-sensitive names, numeric Swift-reference-date converter.
- `EdgeJson.Serialize<T>(T value): byte[]`, `Deserialize<T>(ReadOnlySpan<byte>): T`.
- `EdgeJson.SwiftEpoch = 2001-01-01T00:00:00Z`. Date JSON is seconds since this epoch;
  invalid/non-numeric/out-of-range dates are rejected. Acronym keys remain
  `sourceURL`, `networkID`, `connectedIP`, `desiredIPv4`, `desiredIPv6`.
- `EdgeSwitchException(ErrorKind, string)`; `ValidationException` is an invalid-input
  subclass. Error kinds: `Invalid`, `Conflict`, `VersionConflict`, `Permission`,
  `Unavailable`, `Io`, `Uncertain`. JSON shape failures use `JsonException`.

## Validation and storage

- `DomainValidator.Hostname(string): string`; `ParseInput(string): ParsedDomain`
  (`Hostname`, `Settings`). Bare hostname defaults to WSS/443/`/`; missing JSON
  settings `mode` preserves Swift's legacy HTTP default.
- `IpValidator.Normalize(string): string`, `Family(string): int` (4 or 6),
  `ParseBatch(string): List<string>`. Only the Swift-defined public ranges allowed.
- `ProbeSettings.Validate(): ProbeSettings`; `Url(string hostname): string`;
  `EquivalentTo(ProbeSettings?): bool` compares settings structurally.
- `ConfigurationStore(string directory)`, `Load(): StoreSnapshot`,
  `Save(StoreSnapshot): void` use `configuration-v1.json` and atomic same-directory
  replacement. Local maximum 1 MiB. Invalid existing evidence is never overwritten
  by `Load` and is not silently replaced with empty settings.
- `ConfigurationStore.Validate(IEnumerable<DomainRecord>, DateTimeOffset? now = null): List<DomainRecord>`;
  `Export(IEnumerable<DomainRecord>): byte[]`;
  `PreviewImport(byte[]): List<DomainRecord>` (maximum 512 KiB). Export is also
  capped at 512 KiB so a generated portable file is not larger than its importer allows.
- `StoreSnapshot` contains only `Version = 1`, `Domains`. Windows local transaction
  state is stored separately by the platform/application, not in portable files.
  Export strips desired IPs/results. Import additionally generates new IDs and sets
  each source to `Imported`; unknown `undo`/`pending` fields are ignored, never acted on.

## Hosts and transaction contracts

- `HostsDocument(byte[])`, `State: ManagedState`, `Mappings: List<HostMapping>`,
  `Newline: string`; `Replace(IEnumerable<HostMapping>): byte[]`;
  `Preview(ChangeRequest): ChangePreview`.
- Static `Digest(byte[]): string`, `ValidateMappings(IEnumerable<HostMapping>): List<HostMapping>`,
  `MappingText(IEnumerable<HostMapping>): string`; constants `Begin`, `End`,
  `AppId`, `Separator`, `SeparatorPrefix`. Only UTF-8, including preserved BOM,
  at most 1 MiB. Bytes outside one validated EdgeSwitch v1 block are untouched.
  Digest proof determines the owned separator length (including LF appended to
  an original CR). Restoring retains that separator when necessary to keep an
  externally appended rule on its own line; conflict scans treat the real outside
  prefix and suffix as separate line sequences, never a stripped concatenation.
- `HostMapping(Hostname, Ipv4?, Ipv6?)` has `Addresses` (JSON-ignored), `Validate()`.
- `ManagedState(Digest, Mappings, ManagedDigest)`.
- `ChangeRequest`: `Version = 1`, fresh `Id`, `ExpectedDigest`, `Mappings`,
  `Action` (`ChangeAction.Apply`, `Restore`, `Undo`). Required wire fields are
  required even though default-constructed application DTOs have defaults.
- `RequestValidator.Validate(ChangeRequest): ChangeRequest`; `IsDigest(string?): bool`.
  Reject unknown action/version, empty UUID, malformed digest, excessive/duplicate
  mappings. Returns normalized independent request. Writer must call independently.
- `ChangePreview(Request, Before, After, Diff)`;
  `ChangeReceipt(Id, State, Written, ReadbackVerified, Warning?)`.
- `WriterResult(Status, Receipt?, Error?)`; statuses: `Committed`, `NotWritten`,
  `Uncertain`, `Cancelled`. No Core operation writes a system file or elevates.

## Discovery/probe contracts and ranking

- `DnsSelection`: `Automatic`, `Google`, `Cloudflare`.
- `DiscoveryResult`: `List<Candidate> Candidates`, `List<string> Warnings`,
  `bool IsCloudflare`.
- `IDiscoveryService.DiscoverAsync(string hostname, DnsSelection selection,
  CancellationToken cancellationToken): Task<DiscoveryResult>`.
- `IProbeService.ProbeAsync(string hostname, string ip, ProbeSettings settings,
  Guid networkId, CancellationToken cancellationToken): Task<ProbeSummary>`.
- `CandidateRanking.Rank(DomainRecord domain, IEnumerable<string> automaticIPs,
  Guid networkId, DateTimeOffset now): List<Candidate>`. Caller supplies only this
  completed automatic round's witnessed IPs and removes witnesses after an advanced
  refresh/settings change. Manual/imported overlaps qualify only with an explicit
  current automatic witness, never by source inference. Rank by health ratio,
  healthy median first-byte, healthy median TCP, ordinal normalized IP.
- `CandidateSetUpdater.ReplaceAutomatic(DomainRecord, IEnumerable<Candidate>): DomainRecord`:
  retain manual/imported entries and ownership; replace their overlapping metadata;
  keep IDs/added dates for retained IPs; expire all retained results; replace old
  automatic-only pool rather than accumulate it; atomic capacity failure.
- `DetectionContext(DomainRecord, Guid)` and `IsCurrent(DomainRecord?, Guid): bool`:
  capture independent identity/hostname/settings/network snapshot for late-result guards.
- All limits are exposed in `ProbeLimits`: 4 concurrency, 3 trials, 64 candidates,
  128 domains, 3-second connect, 10-second request, 64 KiB body, 5-minute result age.

DTO property names: `Candidate(Id, Ip, Source, AddedAt, Dns, DnsSources, Cdn, Result)`;
`DnsMetadata(Resolver, QueriedAt, RecordType, Ttl)`; `CdnMetadata(SourceUrl, Cidr, QueriedAt)`;
`ProbeAttempt(Date, ConnectedIp, Tcp, Tls, Http, WebSocket, StatusCode, TcpMilliseconds,
TlsMilliseconds, FirstByteMilliseconds, Health, Error, RedirectHost, BodyTruncated)`;
`ProbeSummary(Attempts, Stale, NetworkId)` with JSON-ignored `HealthyCount`,
`SuccessRate`, `Latest`, `MedianFirstByte`, `MedianTcp`.

Test source: `CoreTests.Run()` in `EdgeSwitch.Tests`, dependency-free `Check` harness.
Assertions and fixtures are authored, not executed by the developer.
