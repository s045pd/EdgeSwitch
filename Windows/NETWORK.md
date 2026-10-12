# Windows network module

`EdgeSwitch.Network` is .NET 10 with framework-only dependencies. The public default
constructors are real implementations, not fixtures:

- `DiscoveryService : IDiscoveryService`: Google + Cloudflare DoH, or the explicitly
  selected one. `DiscoverDnsOnlyAsync(...)` performs no CDN-directory lookup.
- `ProbeService : IProbeService`: three sequential trials for one fixed public IP.
  The application owns the maximum-four-candidates concurrency limit and the
  settings/network-generation guard for late results.

## Transport and limits

All HTTP traffic uses an `IPAddress`/`IPEndPoint` `Socket`, checks the actual remote
endpoint, and uses `SslStream` for HTTPS. The original DNS hostname is TLS
`TargetHost` (SNI and hostname validation) and HTTP `Host`; non-default ports are
included in `Host`. No certificate-validation callback, custom trust store, client
certificate, proxy, redirect, cookie, HTTP-authentication or credential machinery
exists in the default transport. TLS versions follow the operating system defaults;
the normal system trust/hostname checks are not bypassed.

The explicit certificate chain policy uses system trust, `VerificationFlags.NoFlag`
and the TLS server-auth purpose, with `DisableCertificateDownloads=true`. In the
.NET Windows implementation this disables both AIA intermediate retrieval and
automatic root-certificate downloads for this chain operation, avoiding unpinned
native network requests outside the socket cancellation boundary. Missing local or
server-provided chain material therefore fails validation rather than being fetched.
Revocation mode is explicitly `NoCheck`: the probe does not perform CRL/OCSP network
lookups and **does not claim to verify certificate revocation status**. It still
requires an otherwise valid system-trusted chain and the original hostname; no
validation errors are ignored, no trust-all callback is installed, and no machine
certificate-store or Windows policy settings are changed. See Microsoft's
[chain-policy API](https://learn.microsoft.com/en-us/dotnet/api/system.net.security.sslclientauthenticationoptions.certificatechainpolicy?view=net-10.0),
[download control](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.x509certificates.x509chainpolicy.disablecertificatedownloads?view=net-10.0),
[revocation modes](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.x509certificates.x509revocationmode?view=net-10.0)
and [.NET Windows chain flags](https://github.com/dotnet/runtime/blob/v10.0.1/src/libraries/System.Security.Cryptography/src/System/Security/Cryptography/X509Certificates/ChainPal.Windows.BuildChain.cs).

Each connection/handshake has a combined 3-second deadline, and each entire request
has a 10-second deadline. Caller cancellation is propagated, not turned into a
healthy or partially returned round. TCP, TLS and first-byte times are separate
monotonic measurements; first-byte includes connection/handshake time but not DNS.
The owned socket is closed at every attempt exit, including failed authentication.

HTTP uses raw HTTP/1.1 GET with at most 32 KiB of response headers (including
informational responses), 128 fields and eight header blocks. At most 64 KiB of
body is retained. The reader also bounds chunk count/metadata and rejects ambiguous
framing, conflicting/duplicate singleton headers, folded fields and control bytes.
Bodies larger than the cap cannot become DoH/directory documents; a normal HTTP
probe can retain the verified status with `BodyTruncated=true`, as in the Swift
behavior. Unknown-length bodies reaching the cap are conservatively marked
truncated. No decompression is requested or performed.

WebSocket mode creates a fresh cryptographically random 16-byte Base64 challenge
per trial, validates the RFC 6455 SHA-1 accept challenge and the HTTP/1.1 101,
Upgrade and Connection headers, and rejects unsolicited subprotocols/extensions.
It finishes at the opening handshake; it sends no business frames or credentials.
Healthy means that the selected HTTP/handshake check passed, not that node account
credentials or application traffic were validated. Redirects, 403/404, 429 and
521–526 are never healthy, even if included in expected statuses.

## Discovery

DoH endpoints are fixed: `dns.google` through `8.8.8.8`, and
`cloudflare-dns.com` through `1.1.1.1`. Resolver hostnames are never passed to system
DNS. A and AAAA failures are independent, while oversized answers/candidate pools
are fatal rather than silently truncated. Question identity and bounded CNAME
reachability are checked; effective TTL includes the CNAME chain. Only Core-approved
public addresses survive. Normalized IPs are sorted ordinally and sources are merged
in the fixed Google-then-Cloudflare, A-then-AAAA request order, independently of
completion order. The total DNS candidate limit is 64.

The only directory URL is `https://api.cloudflare.com/client/v4/ips`. Its connection
addresses are bootstrapped via the selected DoH sources, IPv4 first, with at most
two fixed-IP HTTPS fetch attempts. A process-memory cache is accepted only for
nonnegative ages strictly below 24 hours; it stores no user hostnames and has no
stale fallback. Cache misses are serialized and cancellation-aware. CIDRs must be
canonical networks of the correct family whose entire interval excludes private
and reserved ranges, not merely have a public first/last address.

Only an intersection between this round's DNS IPs and a fresh directory establishes
Cloudflare recognition. Sampling is bounded arithmetic, never enumeration or a
scan: at most six IPv4 plus two IPv6 candidates inside the remaining 64 total
capacity, excluding duplicates, IPv4 network/broadcast and non-public addresses.
Directory failure preserves the DNS candidates plus a short categorized warning.
There are no baked-in API/candidate addresses and no arbitrary fallback candidates.

## Test seams and verification status

`IDnsFamilyQuery`, `ICloudflareDirectorySource`, `IFixedHttpFetcher`,
`IConnectionFactory` / `INetworkConnection`, and `IHttpResponseReader` allow pure
fake transport tests. DNS, CIDR, HTTP and WebSocket parsers are also directly
callable. Clock, sample seed and WebSocket challenge providers are injectable;
production defaults use UTC and cryptographic randomness.

`tests/EdgeSwitch.Tests/NetworkTests.cs` contains in-memory assertions for partial
DNS failure, source/TTL merging, fatal limits, selected-source endpoint pinning,
directory validation/cache/attempt caps, strict framing and challenge validation,
three-trial identity/timing, failed TLS/peer checks, response limits, cancellation
and health classification. None launches the application, writer, OS resolver or
a real network request.

**These tests have been authored, not executed.** Functional, real-network,
certificate-chain and platform acceptance tests remain user-owned under the
approved Windows specification. Compilation is a separate parent-owned step;
source-only inspection is not a test-pass claim.
