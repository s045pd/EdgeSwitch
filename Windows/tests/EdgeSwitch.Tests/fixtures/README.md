# Swift v1 field-level golden fixtures

These JSON fixtures are hand-authored from the actual `Codable` field names in
`Sources/EdgeSwitchCore/Models.swift` and `DomainStore.swift`; they are not invented
Windows schemas and do not contain user data. They have not been executed through
either runtime during this task. A functional test run remains user-owned.

Swift's default `JSONEncoder` date strategy is numeric seconds since
`Date(timeIntervalSinceReferenceDate: 0)`, or `2001-01-01T00:00:00Z`, not Unix time.
The golden values are deliberately exact binary fractions:

| Field | JSON value | UTC instant |
| --- | ---: | --- |
| portable candidate `addedAt` | 0.125 | 2001-01-01T00:00:00.125Z |
| portable DNS `queriedAt` | 86400 | 2001-01-02T00:00:00Z |
| portable CDN `queriedAt` | 86400.5 | 2001-01-02T00:00:00.500Z |
| local result attempt `date` | 86400.25 | 2001-01-02T00:00:00.250Z |

`swift-portable-v1.json` models an exported `StoreSnapshot` with omitted optionals.
It includes all new optional metadata and locks `sourceURL` spelling. The second
fixture models a Swift local snapshot, including `networkID`, `connectedIP`,
`desiredIPv4`, `undo`, and `pending`; import must retain configuration only,
assign fresh domain/candidate IDs, mark sources imported, and discard execution
state. It must not deserialize a Windows write request from the legacy pending
object. Whitespace/property order is intentionally not a compatibility condition.

The test project must copy `fixtures/**` into its output directory. Default test
execution is pure or temporary-directory-only, with no UAC, hosts, or network.
