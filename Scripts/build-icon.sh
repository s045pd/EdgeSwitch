#!/bin/zsh
set -euo pipefail
ROOT="${0:A:h:h}"
MASTER="$ROOT/Design/2026-10-11-app-icon/EdgeSwitch-Icon.png"
ICONSET="$ROOT/Design/2026-10-11-app-icon/EdgeSwitch.iconset"
mkdir -p "$ICONSET"
for size in 16 32 128 256 512; do
  /usr/bin/sips -s format png -z "$size" "$size" "$MASTER" --out "$ICONSET/icon_${size}x${size}.png" >/dev/null
  retina=$((size * 2))
  /usr/bin/sips -s format png -z "$retina" "$retina" "$MASTER" --out "$ICONSET/icon_${size}x${size}@2x.png" >/dev/null
done
/usr/bin/iconutil --convert icns "$ICONSET" --output "$ROOT/Resources/AppIcon.icns"
printf 'Icon packaged: %s/Resources/AppIcon.icns\n' "$ROOT"
