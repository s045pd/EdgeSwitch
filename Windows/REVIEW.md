# Windows source review record

All reviews were **source-only**. No reviewer ran assertions, production application, network probes, UAC, writer or system hosts operations.

- **Core spec + independent quality:** approved after fixing unmanaged-prefix/suffix conflict scanning and exact owned-separator restoration (including original trailing CR). Golden Swift v1 field/date fixtures and pure assertions authored.
- **Network spec/security:** approved after enforcing production TLS chain options (system trust, hostname check, no AIA/root downloads, explicit no revocation lookup) and preventing vacuous negative fake-probe assertions. Compiler nullable warnings repaired.
- **UI/state/tray:** approved after fresh preview proof immediately before request send; single-snapshot diff; expiry invalidation; current-rule refresh on reopening; DNS-choice invalidation; shared cancel/generation for system diagnostics; panel resize clamping; logical keyboard-focus IDs; delayed no-tray close; explicit hostname item template. Native UI behavior is not claimed tested.
- **Writer spec/security:** approved after bounded hello before impersonation; launch-handle binding/cross-admin limited query and scoped debug privilege; handle-bound ACL/identity; independent private artifact ACLs; exact mandatory label retention; actual target/stage/backup reconciliation; protected durable receipts; no-request vs uncertain classification; expanded authored recovery/protocol fixtures.
- **Writer independent quality:** approved on final re-review after fixing binary-descriptor vs serialized SDDL size mismatch; exact snapshot roundtrip and complete intent serialization are validated before live security changes, and persisted intent bytes are read back through the same bounded decoder. Recovery assertions were authored and compiled, not executed.

Known contract boundary retained, not hidden as a passing test: an interruption during the brief restrictive hosts DACL transition can leave the target inaccessible or missing, requiring administrator review of retained identities/digests/security evidence. No automatic privilege request, content rollback or perfect-CAS promise. Full audit-SACL preservation is not claimed.

Private build / delivery logs are not part of the public repository. See [validation status](../docs/VALIDATION.md) for the published scope and TESTING.md for runtime acceptance.
