#!/bin/zsh
set -euo pipefail
ROOT="${0:A:h:h}"
cd "$ROOT"
MODULE="$ROOT/build/SPM/arm64-apple-macosx/debug"
[[ -f "$MODULE/Modules/EdgeSwitchCore.swiftmodule" ]] || { echo 'Run swift test --scratch-path build/SPM first.'; exit 2; }
mkdir -p build/AppModelTests
swiftc -parse-as-library -swift-version 5 -target arm64-apple-macos14.0 -I "$MODULE/Modules" \
  Tests/EdgeSwitchAppModelTests/RegressionMain.swift \
  Sources/EdgeSwitchApp/AppModel.swift Sources/EdgeSwitchApp/PrivilegedHelperClient.swift \
  Sources/EdgeSwitchApp/SystemNetworkObserver.swift Sources/EdgeSwitchApp/DiscoveryPresentation.swift \
  Sources/EdgeSwitchApp/DiscoveryTestFixtures.swift "$MODULE"/EdgeSwitchCore.build/*.swift.o \
  -o build/AppModelTests/regression-tests
CASES=(domain-preview manual manual-dns-witness manual-pool-collision settings repeat cancel all-failed applied-disappeared)
if (( $# > 0 )); then CASES=("$@"); fi
for CASE in "${CASES[@]}"; do
  FLAGS=()
  case "$CASE" in
    cancel) FLAGS=(--discovery-slow-fixture);;
    all-failed) FLAGS=(--discovery-all-failed-fixture);;
    applied-disappeared) FLAGS=(--discovery-applied-fixture);;
  esac
  build/AppModelTests/regression-tests --ui-testing "--case=$CASE" "${FLAGS[@]}"
done
set +e
UNKNOWN_OUTPUT=$(build/AppModelTests/regression-tests --ui-testing --case=unknown-test-case 2>&1)
UNKNOWN_EXIT=$?
set -e
[[ "$UNKNOWN_EXIT" -eq 2 && "$UNKNOWN_OUTPUT" == 'FAIL: unknown test case: unknown-test-case' ]] || { echo "FAIL: unknown case was not rejected: $UNKNOWN_OUTPUT (exit $UNKNOWN_EXIT)"; exit 1; }
echo 'PASS: unknown case rejected before AppModel/store/hosts access (exit 2)'
