# Remote Commander Browser v0.9.0

## New browser generation

v0.9.0 is the intended next stable-numbered release of the native
Glass Browser. The former separately enabled Glass interface is
now the default; --rc-classic-chrome restores the earlier chrome when
an owner needs a UI rollback. Light/Dark palettes, rounded native
controls, vertical and horizontal tabs, and Chromium overlay scrolling
are native CEF interfaces rather than injected site CSS.

## Native session and Commander

- Restore up to 16 saved ChatGPT tabs with order and selected tab retained.
- Preserve the in-process, read-only conversation observer and
  separate private Commander companion status/monitoring path.
- Never import old cookies, passwords, ChatGPT profiles, or hidden sign-ins.
- Keep an isolated profile for preview/first-time tests and retain
  the existing runtime as rollback until each owner approves the
  default launcher replacement.

## Install packages

The signed/attested CI release workflow builds the Windows
setup, portable Windows ZIP, and Linux tarball. It verifies exact
asset checksums and Sigstore provenance before publishing the
immutable release. A v0.9.0 tag must point to the versioned
source commit containing this document. Do not bypass native
Chromium sandbox or system administrator approval for Linux
setuid sandbox installation.

The Linux archive includes the existing manual transactional installer
as a separate entry point: `./install-transactional.sh INSTALL_ROOT TRUSTED_SANDBOX`.
It requires Python 3 and an already administrator-provisioned, matching
root-owned sandbox helper. It does not invoke sudo, replace the shared
desktop launcher, access existing profiles, or enable automatic updates.
A successful installation exposes `INSTALL_ROOT/current/launch.sh` and
retains a previous version when applicable. The fresh `install.sh TRUSTED_SANDBOX`
entry point uses the same source installer as `scripts/install-local.sh`.
It requires an already-provisioned matching helper under root-owned,
non-writable system ancestors, never invokes sudo, and refuses an
existing shared launcher or desktop entry. The packaged legacy uninstaller does not remove
transactional version directories. Live installation and rollback still
require the separate native and owner admission gates.

## Validation status at version-preparation time

The parent Glass integration PR #135 has passing hosted Linux,
Windows Native, release integrity and companion-contract
workflows; its exact built binaries passed real isolated native
self-tests on Emad Linux, Emad Windows, and HPC-154-66.
These results cover the flagged preview parent source, not yet
the newly default-enabled v0.9.0 source. The actual v0.9.0
tagged-commit CI and publication must be separately verified.

A tagged CI run may produce attested assets, but must create a
**Draft Release**, not automatically publish v0.9.0 as public Stable
or Latest. The separate owner-controlled promotion from Draft to
public Stable requires independently reviewed source, owner-signed-in
Glass 16-tab GUI acceptance and client rollback checks.
A successful tag build grants no fleet installation authority.

Before full stable rollout: secure independent code review,
owner visual GUI acceptance, real authenticated multi-tab
session acceptance without modifying existing profiles, and
rollback on each client. MMZ laptop was temporarily unreachable
during the candidate stage. HPC-159-17 is a headless Commander
Core host and is not a desktop CEF target.

Do not call a version ready for public Stable adoption before
these remaining acceptance checks are complete.
Source lineage: https://github.com/TandemVector-Labs/remote-commander-browser/pull/135
