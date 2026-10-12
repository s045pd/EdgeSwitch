# Notices

EdgeSwitch Windows is a separate native implementation for this project. The existing EdgeSwitch artwork is reused with the project owner's authorization. Segoe UI / Microsoft YaHei UI / Segoe MDL2 Assets are Windows system resources, not redistributed font files.

This self-contained distribution includes Microsoft .NET 10.0.12 and Windows Desktop runtime components. .NET is licensed under the MIT license with associated third-party notices. The exact restored NETCore runtime pack's LICENSE.txt and THIRD-PARTY-NOTICES.txt are preserved in each published runtime directory; the Windows Desktop runtime pack's license is also included as Licenses/WindowsDesktop-LICENSE.txt. Source: https://github.com/dotnet/runtime and https://github.com/dotnet/wpf . Some Windows components are governed by Windows licensing terms.

No third-party application NuGet packages are used; framework/runtime packs are restored from Microsoft's official NuGet source. SDK 10.0.401 is a build dependency, not included in the portable application package. Exact dependency graph is recorded in project packages.lock.json files.

Public services used only when the user starts discovery:
- Google Public DNS: https://dns.google/resolve
- Cloudflare DNS: https://cloudflare-dns.com/dns-query
- Cloudflare IP directory: https://api.cloudflare.com/client/v4/ips

These services and provider names are not affiliations or endorsements.
