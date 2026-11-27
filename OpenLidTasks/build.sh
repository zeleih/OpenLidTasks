#!/bin/bash
set -euo pipefail

project_dir="$(cd "$(dirname "$0")" && pwd)"
build_dir="${OLT_BUILD_DIR:-$project_dir/build}"
app_dir="$build_dir/OpenLidTasks.app"
app_bin="$app_dir/Contents/MacOS/OpenLidTasks"
helper_bin="$app_dir/Contents/MacOS/OpenLidTasksHelper"

if [[ $# -gt 1 ]] || [[ $# -eq 1 && "$1" != "--install" ]]; then
  echo "Usage: ./build.sh [--install]" >&2
  exit 2
fi

# OLT_BUILD_DIR builds a throw-away copy somewhere else (for testing while the app is running).
if [[ -n "${OLT_BUILD_DIR:-}" && $# -eq 1 ]]; then
  echo "OLT_BUILD_DIR cannot be combined with --install." >&2
  exit 2
fi

if [[ -z "${OLT_BUILD_DIR:-}" ]] && /usr/bin/pgrep -x OpenLidTasks >/dev/null; then
  echo "Quit OpenLidTasks and wait for any session to stop before rebuilding." >&2
  exit 1
fi

compile=(/usr/bin/xcrun clang -fobjc-arc -Wall -Wextra -Werror -Wno-unused-parameter
  -mmacosx-version-min=13.0 "$project_dir/main.m"
  -framework Cocoa -framework IOKit -framework AVKit -framework AVFoundation)

/bin/rm -rf "$app_dir"
/bin/mkdir -p "$app_dir/Contents/MacOS"

# 1. The helper: the only code that ever runs as root. The app installs a copy of it in
#    /Library/PrivilegedHelperTools and runs that copy, after checking its SHA-256.
"${compile[@]}" -DOLT_HELPER -o "$helper_bin"
# Hardened runtime: blocks DYLD_INSERT_LIBRARIES and unsigned library loading.
/usr/bin/codesign --force --options runtime --identifier local.openlidtasks.helper --sign - "$helper_bin"
helper_sha="$(/usr/bin/shasum -a 256 "$helper_bin" | /usr/bin/awk '{print $1}')"

# 2. The app, built knowing the exact helper it belongs to.
"${compile[@]}" -DHELPER_SHA256="\"$helper_sha\"" -o "$app_bin"
/bin/cp "$project_dir/Info.plist" "$app_dir/Contents/Info.plist"
# Finder/file-provider metadata is not valid in a signed bundle. Leave quarantine intact.
/usr/bin/xattr -dr com.apple.FinderInfo "$app_dir" 2>/dev/null || true
/usr/bin/xattr -dr com.apple.ResourceFork "$app_dir" 2>/dev/null || true
/usr/bin/codesign --force --options runtime --sign - "$app_dir"
/usr/bin/codesign --verify --deep --strict --verbose "$app_dir"
if [[ "$(/usr/bin/shasum -a 256 "$helper_bin" | /usr/bin/awk '{print $1}')" != "$helper_sha" ]]; then
  echo "The helper changed while the app was being signed." >&2
  exit 1
fi

"$helper_bin" --self-test
"$app_bin" --self-test

/bin/rm -f "$build_dir/OpenLidTasks-macOS.zip"
/usr/bin/ditto -c -k --sequesterRsrc --keepParent "$app_dir" "$build_dir/OpenLidTasks-macOS.zip"

if [[ "${1:-}" == "--install" ]]; then
  # Copy and check the new app first; the old one is replaced only once the copy is good.
  staged=/Applications/.OpenLidTasks.app.installing
  /bin/rm -rf "$staged"
  /usr/bin/ditto "$app_dir" "$staged"
  /usr/bin/codesign --verify --deep --strict "$staged"
  /bin/rm -rf /Applications/OpenLidTasks.app
  /bin/mv "$staged" /Applications/OpenLidTasks.app
  echo "Installed: /Applications/OpenLidTasks.app"
  echo "The next start installs the helper under /Library/PrivilegedHelperTools with the same administrator prompt."
else
  echo "Built: $app_dir"
fi
