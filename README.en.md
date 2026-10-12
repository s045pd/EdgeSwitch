# EdgeSwitch

**Discover IPs. Verify connectivity. Switch only after confirmation.**

[简体中文](README.md) · [Build](#build) · [Security](SECURITY.md) · [MIT License](LICENSE)

EdgeSwitch is a native macOS and Windows utility for HTTP / WebSocket endpoints behind a CDN. It discovers candidate IP addresses, probes them directly while preserving the original TLS SNI and HTTP Host, and applies a confirmed override in a dedicated system `hosts` block.

It is **not a proxy client**. It does not read subscriptions, UUIDs, passwords or client configuration, and does not change system DNS servers, proxies or network adapters. Client-side DNS, Fake-IP and caches can bypass system `hosts`.

> **Preview software.** The current source versions are macOS 1.1.4 and Windows 1.0.0. Builds and isolated visual checks are not end-to-end acceptance. See [validation status](docs/VALIDATION.md). Locally development-signed binaries are not published with this repository; build from source below.

## Interface

| macOS | Windows |
| --- | --- |
| <img src="docs/screenshots/macos-main.png" width="532" alt="macOS isolated visual fixture"> | <img src="docs/screenshots/windows-main.png" width="532" alt="Windows offline WPF fixture"> |
| <img src="docs/screenshots/macos-menu.png" width="294" alt="macOS menu component"> | <img src="docs/screenshots/windows-tray.png" width="294" alt="Windows tray component"> |

All images use labeled, deterministic fixture data, not live node results. Windows images are offline renders of actual WPF components, not evidence of native tray interactions or physical monitor DPI behavior.

## Features

- Multi-source A / AAAA discovery through Google and Cloudflare DoH, with TTL and provenance.
- A small Cloudflare candidate supplement **only when** current DNS results match a fresh official proxy range. No subnet scanning.
- Direct fixed-IP TCP / TLS / HTTP / WebSocket probes; strict hostname and certificate validation, and a validated WebSocket upgrade challenge.
- Recommendations limited to fresh, healthy automatic candidates in the current network and configuration context.
- Explicit diff confirmation before switching; managed-block-only restore and guarded undo.
- Compact graphite main window and shared-state menu-bar / system-tray panel.
- Domain management, portable v1 JSON configuration, advanced manual candidates and redacted diagnostics.

The current endpoint model requires the **server hostname, TLS SNI and WebSocket Host to be identical**. A successful protocol probe is not verification of account credentials or proxy business traffic.

## Platforms

| Platform | Target | Privileged operations |
| --- | --- | --- |
| macOS | macOS 14+, Apple Silicon / arm64 | Authenticated, signed `SMAppService` helper approved by the OS |
| Windows | Intel / AMD x64; Windows 11 primary, Windows 10 compatibility target | Normal-user WPF app; a one-shot UAC writer only after a confirmed change |

No Windows service, driver or startup task is installed. macOS Intel, Windows ARM64 / x86 and Windows 7 / 8 distribution builds are not provided. Individual Windows versions remain subject to user acceptance and Microsoft's runtime support policy.

## Workflow

1. Add your domain or a URL such as `wss://edge.example.com:443/ws`; set the actual port and path.
2. Start discovery and wait for layered probe results.
3. Select **Switch…**, review the exact rule diff and approve the operation.
4. Reconnect your proxy client and verify it uses system resolution.
5. Use **Restore system resolution…** when finished. **Quitting or deleting the app does not remove existing overrides.**

Detailed guides: [macOS (Chinese)](docs/使用指南.md), [Windows (Chinese)](Windows/README.zh-CN.md).

## Build

```bash
git clone https://github.com/s045pd/EdgeSwitch.git
cd EdgeSwitch
```

### macOS

Requires full Xcode and [XcodeGen](https://github.com/yonaskolb/XcodeGen). The Swift package manifest requires Swift 5.9; the build script targets arm64.

```bash
./Scripts/build.sh
open build/Release/EdgeSwitch.app
```

The default ad-hoc build supports inspection and network probes, **not privileged writes**. To use the helper, build with your own existing signing identity and Team ID, then register and approve it in the app / System Settings:

```bash
EDGESWITCH_SIGN_IDENTITY='Apple Development' \
EDGESWITCH_TEAM='<YOUR_TEAM_ID>' \
./Scripts/build.sh
```

Production distribution requires your own Developer ID, Hardened Runtime and notarization. A local development signature is not a production release. Do not disable system protections.

### Windows x64

Run on Windows. The SDK and runtime versions are pinned in `Windows/global.json` and `Windows/Directory.Build.props`.

```powershell
cd Windows
.\scripts\Bootstrap-SDK.ps1
$dotnet = "$env:LOCALAPPDATA\EdgeSwitchBuild\20261011-x64\dotnet\dotnet.exe"
.\scripts\Build.ps1 -Dotnet $dotnet
.\scripts\Publish.ps1 -Dotnet $dotnet
```

The self-contained directory / ZIP is created under `Windows/publish/`. Extract it completely and launch `EdgeSwitch.exe`; keep the `Writer/` directory and all DLLs. No separate .NET installation is required for end users. Builds without an Authenticode certificate are unsigned. Scripts compile and package only; they do not run the app, tests, UAC or hosts operations. See [Windows build / testing notes](Windows/TESTING.md) for execution-policy details.

## Testing and safety

Tests are included, but the latest public source must not be described as fully tested. Commands for deliberate, local execution:

```bash
swift test
./Scripts/test-app-model.sh
```

```powershell
# From Windows/, after building:
& $dotnet run --project tests/EdgeSwitch.Tests -c Release --no-build
```

The Windows assertion harness defaults to pure, fake-transport and sandbox checks. Real network, UI, helper / UAC and system changes are separate manual acceptance steps. There is no workflow that automatically runs those operations.

Uncertain transactions retain evidence rather than blindly replaying or restoring a whole-file backup. During the Windows writer's brief restrictive-ACL phase, a crash can leave `hosts` inaccessible or missing and require administrator review. Windows TLS probes preserve system trust and hostname checks, disable certificate downloads and do not perform revocation lookups.

Read [security policy](SECURITY.md), [macOS implementation](docs/SECURITY.md), [Windows implementation](Windows/SECURITY.md), [recovery guidance](Windows/SAFETY.zh-CN.md) and [validation scope](docs/VALIDATION.md) before system-level use.

## Contributing and license

See [CONTRIBUTING.md](CONTRIBUTING.md). Never post credentials, subscriptions, real node configuration, complete hosts files or unredacted logs in public issues.

MIT licensed. Third-party runtimes and system components retain their own licenses; see [notices](THIRD_PARTY_NOTICES.md).
