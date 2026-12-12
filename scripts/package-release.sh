#!/usr/bin/env bash
set -euo pipefail
umask 022

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
VERSION=$(tr -d '[:space:]' < "$ROOT/VERSION")
BUILD="$ROOT/build/bin"
CEF="$ROOT/.deps/cef"
DIST="$ROOT/dist"
NAME="remote-commander-browser-v${VERSION}-linux-x86_64"
STAGE="$DIST/$NAME"
ARCHIVE="$DIST/$NAME.tar.gz"
ICON_SOURCE="$ROOT/assets/remote-commander-browser-logo.png"
ICON_SHA256="d724415693a4a4da8c20a065db978467ae979714d9b0559ace7dc33035461195"

[[ -x "$BUILD/chatgpt-cef-v2" ]] || { printf 'Build first.\n' >&2; exit 20; }
[[ -f "$CEF/LICENSE.txt" && -f "$CEF/CREDITS.html" ]] || { printf 'Pinned CEF license/credits missing.\n' >&2; exit 21; }
[[ -f "$ICON_SOURCE" && ! -L "$ICON_SOURCE" ]] || { echo 'Official Browser icon unavailable' >&2; exit 22; }
[[ "$(sha256sum "$ICON_SOURCE" | awk '{print $1}')" == "$ICON_SHA256" ]] || { echo 'Official Browser icon hash mismatch' >&2; exit 23; }

rm -rf "$STAGE"
mkdir -p "$STAGE/runtime" "$STAGE/third_party" "$STAGE/assets"
cp "$ICON_SOURCE" "$STAGE/assets/remote-commander-browser-logo.png"
cp -a "$BUILD/." "$STAGE/runtime/"
cp "$CEF/LICENSE.txt" "$STAGE/third_party/CEF_LICENSE.txt"
cp "$CEF/CREDITS.html" "$STAGE/third_party/CEF_CREDITS.html"
cp "$ROOT/NOTICE.md" "$ROOT/THIRD_PARTY_NOTICES.md" "$ROOT/RELEASE_NOTES.md" "$STAGE/"

# Both source and packaged fresh installs use the same guarded implementation.
mkdir -p "$STAGE/scripts"
install -m 0755 "$ROOT/scripts/install-local.sh" "$STAGE/scripts/install-local.sh"
cat > "$STAGE/install.sh" <<'INSTALL'
#!/usr/bin/env bash
set -euo pipefail
HERE=$(cd -- "$(dirname -- "$0")" && pwd -P)
[[ $# -eq 1 ]] || { printf 'Usage: %s TRUSTED_SANDBOX\n' "$0" >&2; exit 2; }
exec bash "$HERE/scripts/install-local.sh" "$1" "$HERE/runtime"
INSTALL

# Package the same guarded uninstaller tested from the source tree.
# No duplicate deletion implementation or implicit profile purge.
mkdir -p "$STAGE/scripts"
cp "$ROOT/VERSION" "$STAGE/VERSION"
install -m 0755 "$ROOT/scripts/uninstall-local.sh" "$STAGE/scripts/uninstall-local.sh"
install -m 0755 "$ROOT/scripts/linux_transactional_install.py" "$STAGE/scripts/linux_transactional_install.py"
cat > "$STAGE/install-transactional.sh" <<'TRANSACTIONAL'
#!/usr/bin/env bash
set -euo pipefail
umask 077
HERE=$(cd -- "$(dirname -- "$0")" && pwd -P)
[[ $# -eq 2 ]] || { printf 'Usage: %s INSTALL_ROOT TRUSTED_SANDBOX\n' "$0" >&2; exit 2; }
VERSION=$(tr -d '[:space:]' < "$HERE/VERSION")
exec python3 "$HERE/scripts/linux_transactional_install.py" \
  --source="$HERE/runtime" --install-root="$1" --trusted-sandbox="$2" --version="$VERSION"
TRANSACTIONAL
chmod 0755 "$STAGE/install-transactional.sh"
cat > "$STAGE/uninstall.sh" <<'UNINSTALL'
#!/usr/bin/env bash
set -euo pipefail
HERE=$(cd -- "$(dirname -- "$0")" && pwd -P)
[[ $# -eq 0 ]] || { printf 'PACKAGED_UNINSTALL_ARGUMENT_REFUSED\n' >&2; exit 2; }
exec bash "$HERE/scripts/uninstall-local.sh"
UNINSTALL
chmod 0755 "$STAGE/install.sh" "$STAGE/uninstall.sh"

cat > "$STAGE/README.txt" <<'TXT'
Unofficial third-party ChatGPT CEF client for Linux.
For a fresh install only, run ./install.sh TRUSTED_SANDBOX.
It refuses an existing shared launcher or desktop entry, uses an already
administrator-provisioned matching helper in a protected system directory,
and does not invoke sudo or modify that helper.
For a side-by-side installation, use Python 3 and:
  ./install-transactional.sh INSTALL_ROOT TRUSTED_SANDBOX
Supply a separately administrator-provisioned trusted sandbox matching the packaged helper.
The transactional path never invokes sudo, never changes the default desktop launcher or
profile, and retains the previous version for rollback. Launch from INSTALL_ROOT/current/launch.sh
only after successful validation and owner acceptance. It is not an automatic updater.
Run ./uninstall.sh to retire the fresh-install runtime of this version; it refuses unsafe paths and shared sandbox dependencies. Transactional version directories are not removed by this command.
The ChatGPT browser profile is stored separately under ~/.config/chatgpt-cef-v2 and is preserved by packaged uninstall.
See NOTICE.md and THIRD_PARTY_NOTICES.md.
TXT

(
  cd "$STAGE"
  find . -type f ! -name SHA256SUMS.txt -print0 | sort -z | xargs -0 sha256sum
) > "$STAGE/SHA256SUMS.txt"
(cd "$STAGE" && sha256sum -c SHA256SUMS.txt >/dev/null)

rm -f "$ARCHIVE" "$ARCHIVE.sha256"
tar -C "$DIST" -czf "$ARCHIVE" "$NAME"
(cd "$DIST" && sha256sum "$NAME.tar.gz" > "$NAME.tar.gz.sha256")
printf 'PACKAGE=%s\nSHA256=%s\n' "$ARCHIVE" "$(awk '{print $1}' "$ARCHIVE.sha256")"
