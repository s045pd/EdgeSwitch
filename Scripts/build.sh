#!/bin/zsh
set -euo pipefail
ROOT="${0:A:h:h}"
cd "$ROOT"
command -v xcodegen >/dev/null || { echo '需要已安装的 XcodeGen；不自动下载。'; exit 1; }
xcodegen generate
SIGN_ARGS=(CODE_SIGN_IDENTITY=- DEVELOPMENT_TEAM= CODE_SIGNING_ALLOWED=YES CODE_SIGN_STYLE=Manual)
if [[ "${EDGESWITCH_SIGN_IDENTITY:-}" != "" ]]; then
  [[ "${EDGESWITCH_TEAM:-}" != "" ]] || { echo '设置 EDGESWITCH_TEAM。'; exit 1; }
  SIGN_ARGS=("CODE_SIGN_IDENTITY=$EDGESWITCH_SIGN_IDENTITY" "DEVELOPMENT_TEAM=$EDGESWITCH_TEAM" CODE_SIGNING_ALLOWED=YES CODE_SIGN_STYLE=Manual)
fi
xcodebuild -project EdgeSwitch.xcodeproj -scheme EdgeSwitch -configuration Release -derivedDataPath "$ROOT/build/DerivedData" -destination 'platform=macOS,arch=arm64' "${SIGN_ARGS[@]}" build
mkdir -p build/Release
/usr/bin/ditto build/DerivedData/Build/Products/Release/EdgeSwitch.app build/Release/EdgeSwitch.app
test -x build/Release/EdgeSwitch.app/Contents/MacOS/EdgeSwitchHelper
test -f build/Release/EdgeSwitch.app/Contents/Library/LaunchDaemons/com.edgeswitch.helper.plist
/usr/bin/codesign --verify --deep --strict --verbose=2 build/Release/EdgeSwitch.app
printf '\n输出：%s/build/Release/EdgeSwitch.app\n' "$ROOT"
