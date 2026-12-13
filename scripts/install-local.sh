#!/usr/bin/env bash
# Shared fresh-install implementation for source builds and Linux packages.
# No privilege changes: the matching helper must already be administrator-provisioned.
set -euo pipefail
umask 077
[[ $# -ge 1 && $# -le 2 ]] || { printf 'Usage: %s TRUSTED_SANDBOX [RUNTIME_SOURCE]\n' "$0" >&2; exit 2; }
ROOT=$(cd -- "$(dirname -- "$0")/.." && pwd -P)
VERSION=$(tr -d '[:space:]' < "$ROOT/VERSION")
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z][0-9A-Za-z.-]*)?$ ]] || { printf 'PACKAGED_INSTALL_VERSION_REFUSED\n' >&2; exit 21; }
BUILD="$ROOT/build/bin"
if [[ $# -eq 2 ]]; then BUILD=$2; fi
BUILD=$(realpath -e -- "$BUILD")
# R206: StageOnly is an isolated developer-only payload copy.
# It never runs sudo, writes a launcher or desktop file, or accesses browser userdata.
if [[ "$#" -gt 0 && "$1" == '--stage-only' ]]; then
  [[ "$#" == 1 ]] || { echo R206_STAGE_ONLY_UNKNOWN_ARGUMENTS >&2; exit 23; }
  STAGE_BASE="$ROOT/test/stage-r206"
  STAGE="$STAGE_BASE/runtime-v$VERSION"
  [[ ! -e "$STAGE_BASE" && ! -L "$STAGE_BASE" ]] || { echo R206_STAGE_ONLY_NO_BLIND_RERUN >&2; exit 24; }
  [[ ! -L "$BUILD" && ! -L "$ROOT/build" ]] || { echo R206_BUILD_SYMLINK_DENIED >&2; exit 25; }
  [[ -z "$(find "$BUILD" -type l -print -quit)" ]] || { echo R206_SOURCE_SYMLINK_DENIED >&2; exit 25; }
  mkdir -m 700 "$STAGE_BASE"
  cp -a -- "$BUILD" "$STAGE"
  [[ -x "$STAGE/chatgpt-cef-v2" && -f "$STAGE/chrome-sandbox" ]] || { echo R206_STAGE_PAYLOAD_INCOMPLETE >&2; exit 26; }
  BIN_SHA="$(sha256sum "$BUILD/chatgpt-cef-v2" | cut -d' ' -f1)"
  SAN_SHA="$(sha256sum "$BUILD/chrome-sandbox" | cut -d' ' -f1)"
  [[ "$(sha256sum "$STAGE/chatgpt-cef-v2" | cut -d' ' -f1)" == "$BIN_SHA" ]] || { echo R206_STAGE_EXE_SHA_MISMATCH >&2; exit 27; }
  [[ "$(sha256sum "$STAGE/chrome-sandbox" | cut -d' ' -f1)" == "$SAN_SHA" ]] || { echo R206_STAGE_SANDBOX_SHA_MISMATCH >&2; exit 28; }
  printf 'R206_STAGE_ONLY_PASS version=%s root=%s binarySha=%s sandboxSha=%s\n' "$VERSION" "$STAGE" "$BIN_SHA" "$SAN_SHA"
  printf 'R206_USER_PROFILE_UNTOUCHED path=%s\n' "$HOME/.config/chatgpt-cef-v2"
  exit 0
fi
APPROOT="$HOME/.local/share/chatgpt-cef-v2"
RUNTIME="$APPROOT/runtime-v$VERSION"
LAUNCHER="$HOME/.local/bin/chatgpt-cef-v2"
DESKTOP="$HOME/.local/share/applications/chatgpt-cef-v2.desktop"
# Verified first-party visual asset, reused from the exact-hash release packager.
ICON_SOURCE="$ROOT/assets/remote-commander-browser-logo.png"
ICON_TARGET="$HOME/.local/share/icons/hicolor/512x512/apps/remote-commander-browser.png"
ICON_SHA256="d724415693a4a4da8c20a065db978467ae979714d9b0559ace7dc33035461195"
[[ -f "$BUILD/chatgpt-cef-v2" && ! -L "$BUILD/chatgpt-cef-v2" && -x "$BUILD/chatgpt-cef-v2" && -f "$BUILD/chrome-sandbox" && ! -L "$BUILD/chrome-sandbox" ]] || { printf 'PACKAGED_INSTALL_PAYLOAD_MISSING\n' >&2; exit 20; }
[[ ! -e "$RUNTIME" && ! -L "$RUNTIME" ]] || { printf 'PACKAGED_INSTALL_TARGET_EXISTS\n' >&2; exit 20; }
[[ "$(realpath -e -- "$HOME")" == "$HOME" ]] || { printf 'PACKAGED_INSTALL_HOME_REFUSED\n' >&2; exit 21; }
for parent in "$HOME/.local" "$HOME/.local/share" "$APPROOT" "$HOME/.local/bin" "$HOME/.local/share/applications"; do
  [[ ! -L "$parent" ]] || { printf 'PACKAGED_INSTALL_ANCESTOR_REFUSED\n' >&2; exit 21; }
done
for existing in "$LAUNCHER" "$DESKTOP"; do
  [[ ! -e "$existing" && ! -L "$existing" ]] || { printf 'PACKAGED_INSTALL_EXISTING_LAUNCHER_REFUSED: use the manual transactional installer\n' >&2; exit 22; }
done
# No foreign, symlinked or replaced asset may be silently overwritten.
[[ -f "$ICON_SOURCE" && ! -L "$ICON_SOURCE" ]] || {
  echo PACKAGED_INSTALL_OFFICIAL_ICON_UNAVAILABLE >&2; exit 26;
}
[[ "$(sha256sum -- "$ICON_SOURCE" | awk '{print $1}')" == "$ICON_SHA256" ]] || {
  echo PACKAGED_INSTALL_OFFICIAL_ICON_HASH_MISMATCH >&2; exit 26;
}
ICON_DIR="$(dirname -- "$ICON_TARGET")"
for parent in "$HOME/.local/share/icons" "$HOME/.local/share/icons/hicolor" \
              "$HOME/.local/share/icons/hicolor/512x512" "$ICON_DIR"; do
  [[ ! -L "$parent" ]] || { echo PACKAGED_INSTALL_ICON_ANCESTOR_REFUSED >&2; exit 27; }
done
if [[ -e "$ICON_TARGET" || -L "$ICON_TARGET" ]]; then
  [[ -f "$ICON_TARGET" && ! -L "$ICON_TARGET" &&
    "$(sha256sum -- "$ICON_TARGET" | awk '{print $1}')" == "$ICON_SHA256" ]] || {
    echo PACKAGED_INSTALL_EXISTING_ICON_REFUSED >&2; exit 28;
  }
fi
# This guard is deliberately executed before creating any installation paths.
# Use the canonical external helper, not a mutable user-writable payload path.
helper=$(realpath -e -- "$1") || { printf 'PACKAGED_INSTALL_SANDBOX_UNTRUSTED\n' >&2; exit 25; }
[[ -f "$helper" && ! -L "$helper" ]] || { printf 'PACKAGED_INSTALL_SANDBOX_UNTRUSTED\n' >&2; exit 25; }
read -r uid gid mode < <(stat -Lc '%u %g %a' -- "$helper")
[[ "$uid" == 0 && "$gid" == 0 && "$mode" == 4755 ]] || { printf 'PACKAGED_INSTALL_SANDBOX_UNTRUSTED\n' >&2; exit 25; }
parent=$(dirname -- "$helper")
while :; do
  read -r uid mode < <(stat -Lc '%u %a' -- "$parent")
  if [[ "$uid" != 0 || ! "$mode" =~ ^[0-7]{3,4}$ ]] || (( (8#$mode & 8#022) != 0 )); then
    printf 'PACKAGED_INSTALL_SANDBOX_ANCESTOR_UNTRUSTED\n' >&2; exit 25
  fi
  [[ "$parent" == / ]] && break
  parent=$(dirname -- "$parent")
done
SAN_SHA=$(sha256sum -- "$BUILD/chrome-sandbox" | awk '{print $1}')
[[ "$(sha256sum -- "$helper" | awk '{print $1}')" == "$SAN_SHA" ]] || { printf 'PACKAGED_INSTALL_SANDBOX_HASH_MISMATCH\n' >&2; exit 25; }
mkdir -p "$APPROOT" "$HOME/.local/bin" "$HOME/.local/share/applications"
# An exclusive mkdir prevents replacing an existing version. Leave a failed
# partial copy for explicit inspection, never recursively delete unknown data.
mkdir -- "$RUNTIME"
shopt -s dotglob nullglob
for part in "$BUILD"/*; do
  [[ "$(basename -- "$part")" == chrome-sandbox ]] && continue
  cp -a -- "$part" "$RUNTIME/"
done
ln -s -- "$helper" "$RUNTIME/chrome-sandbox"
BIN_SHA=$(sha256sum -- "$RUNTIME/chatgpt-cef-v2" | awk '{print $1}')
# Do not overwrite any launcher or desktop entry that appeared after preflight.
set -o noclobber
{
  printf '%s\n' '#!/usr/bin/env bash' 'set -euo pipefail' 'umask 077'
  printf 'RUNTIME="$HOME/.local/share/chatgpt-cef-v2/runtime-v%s"\n' "$VERSION"
  printf 'EXPECTED_BIN_SHA=%q\nEXPECTED_SANDBOX_SHA=%q\nEXPECTED_HELPER=%q\n' "$BIN_SHA" "$SAN_SHA" "$helper"
  cat <<'LAUNCH'
BIN="$RUNTIME/chatgpt-cef-v2"
SANDBOX="$RUNTIME/chrome-sandbox"
fail(){ printf 'ChatGPT CEF V2: %s\n' "$1" >&2; exit "$2"; }
[[ -f "$BIN" && ! -L "$BIN" && -x "$BIN" ]] || fail "executable missing" 20
[[ -L "$SANDBOX" && -f "$SANDBOX" ]] || fail "sandbox missing" 21
[[ "$(realpath -e -- "$SANDBOX")" == "$EXPECTED_HELPER" ]] || fail "sandbox target mismatch" 22
read -r uid gid mode < <(stat -Lc '%u %g %a' -- "$SANDBOX")
[[ "$mode" == 4755 && "$uid" == 0 && "$gid" == 0 ]] || fail "unsafe sandbox permissions" 22
[[ "$(sha256sum -- "$BIN" | awk '{print $1}')" == "$EXPECTED_BIN_SHA" ]] || fail "binary SHA256 mismatch" 23
[[ "$(sha256sum -- "$SANDBOX" | awk '{print $1}')" == "$EXPECTED_SANDBOX_SHA" ]] || fail "sandbox SHA256 mismatch" 24
cd "$RUNTIME"
exec "$BIN" "$@"
LAUNCH
} > "$LAUNCHER"
chmod 0755 "$LAUNCHER"
# Asset is user-local and cosmetic. Pin exact bytes and never clobber any
# pre-existing file, even if an attacker creates one after initial preflight.
for parent in "$HOME/.local/share/icons" "$HOME/.local/share/icons/hicolor" \
              "$HOME/.local/share/icons/hicolor/512x512" "$ICON_DIR"; do
  [[ ! -L "$parent" ]] || { echo PACKAGED_INSTALL_ICON_ANCESTOR_REFUSED >&2; exit 27; }
done
mkdir -p -- "$ICON_DIR"
if [[ ! -e "$ICON_TARGET" && ! -L "$ICON_TARGET" ]]; then
  ( set -o noclobber; cat -- "$ICON_SOURCE" > "$ICON_TARGET" ) || {
    echo PACKAGED_INSTALL_ICON_EXCLUSIVE_CREATE_FAILED >&2; exit 29;
  }
  chmod 0644 -- "$ICON_TARGET"
fi
[[ -f "$ICON_TARGET" && ! -L "$ICON_TARGET" &&
  "$(sha256sum -- "$ICON_TARGET" | awk '{print $1}')" == "$ICON_SHA256" ]] || {
  echo PACKAGED_INSTALL_ICON_POSTCOPY_HASH_REFUSED >&2; exit 29;
}
cat > "$DESKTOP" <<DESKTOP
[Desktop Entry]
Version=1.0
Type=Application
Name=Remote Commander Browser
Comment=Remote Commander Browser native CEF shell
Exec=$LAUNCHER
TryExec=$LAUNCHER
Icon=remote-commander-browser
Terminal=false
Categories=Network;Utility;
StartupWMClass=ChatGPT-CEF-V2
StartupNotify=false
DESKTOP
chmod 0644 "$DESKTOP"
printf 'INSTALL=PASS\nRUNTIME=%s\nLAUNCHER=%s\nBINARY_SHA256=%s\n' "$RUNTIME" "$LAUNCHER" "$BIN_SHA"
printf 'Profile data is preserved. The administrator-provisioned sandbox is not modified.\n'
