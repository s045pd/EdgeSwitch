#!/bin/zsh
set -euo pipefail
ROOT="${0:A:h:h}"
cd "$ROOT"
MODULE="$ROOT/build/SPM/arm64-apple-macosx/debug"
[[ -f "$MODULE/Modules/EdgeSwitchCore.swiftmodule" ]] || { echo 'Run swift test --scratch-path build/SPM first.'; exit 2; }
mkdir -p build/PublicDiscoveryCheck Evidence/Discovery
swiftc -parse-as-library -swift-version 5 -target arm64-apple-macos14.0 -I "$MODULE/Modules" \
  Scripts/check-public-discovery.swift "$MODULE"/EdgeSwitchCore.build/*.swift.o \
  -o build/PublicDiscoveryCheck/public-discovery-check
build/PublicDiscoveryCheck/public-discovery-check
