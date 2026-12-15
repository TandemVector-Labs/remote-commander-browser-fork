#!/usr/bin/env python3
"""Linux Browser *manual* atomic version swap. OFFLINE, no automatic update.

No download, credential, GUI, root escalation or mutable in-place upgrade.
A release update is NOT trusted merely because this script accepts a source dir:
the publisher trust/TUF gate belongs upstream and remains CLOSED.
"""
from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
import pwd
from pathlib import Path
import re
import shlex
import shutil
import signal
import selectors
import stat
import subprocess
import time
import sys
from datetime import datetime, timezone


class InstallError(RuntimeError):
    pass


def ensure(condition: bool, code: str):
    if not condition:
        raise InstallError(code)


def sha256(p: Path, *, dir_fd: int | None = None) -> str:
    """Hash a bounded regular file without following a leaf symlink or FIFO."""
    h = hashlib.sha256()
    fd = os.open(p, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW,
                 dir_fd=dir_fd)
    with os.fdopen(fd, "rb") as f:
        info = os.fstat(f.fileno())
        ensure(stat.S_ISREG(info.st_mode), "PAYLOAD_NOT_REGULAR_FILE")
        limit = 4_000_000_000
        ensure(info.st_size < limit, "PAYLOAD_FILE_TOO_LARGE")
        total = 0
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            total += len(chunk)
            ensure(total < limit, "PAYLOAD_FILE_TOO_LARGE")
            h.update(chunk)
    return h.hexdigest()


def open_absolute_directory_no_symlinks(path: Path, *, create: bool = False) -> int:
    """Walk each absolute component under held FDs; never follow parents.

    The caller has already validated the canonical write namespace. A
    rename/symlink swap of an ancestor must not redirect mkdir/open into an
    unrelated directory. Return a held final directory for inode validation.
    """
    ensure(path.is_absolute(), "INSTALL_ROOT_NOT_ABSOLUTE")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    # This installer is Linux-only: the trusted starting inode is always '/'.
    # Never derive even the first open path from a caller-selected destination.
    parent_fd = os.open("/", flags)
    try:
        for component in path.parts[1:]:
            ensure(component not in ("", ".", "..") and os.sep not in component,
                   "INSTALL_ROOT_UNSAFE_COMPONENT")
            try:
                child_fd = os.open(component, flags, dir_fd=parent_fd)
            except FileNotFoundError:
                if not create:
                    raise
                os.mkdir(component, 0o700, dir_fd=parent_fd)
                child_fd = os.open(component, flags, dir_fd=parent_fd)
            os.close(parent_fd)
            parent_fd = child_fd
        return parent_fd
    except BaseException:
        os.close(parent_fd)
        raise


def sync_dir(path: Path):
    """Persist directory entries, including symlink renames on POSIX filesystems."""
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def raise_walk_error(error: OSError):
    """Refuse incomplete traversal rather than silently omitting entries."""
    raise error


def sync_payload(root: Path, *, dir_fd: int | None = None):
    """Sync staged files using held directory fds, never a reopened pathname.

    Do not follow symlinks or allow a late FIFO/device substitution to block
    an installer before the version-pointer transaction.
    """
    for _, _, filenames, directory_fd in os.fwalk(
            root, topdown=False, follow_symlinks=False, onerror=raise_walk_error,
            dir_fd=dir_fd):
        for name in filenames:
            entry = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
            if stat.S_ISLNK(entry.st_mode):
                # The validated root-owned chrome-sandbox alias is intentional.
                continue
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                         dir_fd=directory_fd)
            try:
                ensure(stat.S_ISREG(os.fstat(fd).st_mode),
                       "PAYLOAD_NOT_REGULAR_FILE")
                os.fsync(fd)
            finally:
                os.close(fd)
        os.fsync(directory_fd)



def capture_bounded_qa_output(child: subprocess.Popen, seconds: int):
    """Read both canary pipes with a hard per-stream cap and shared timeout."""
    limit = 8 * 1024 * 1024
    deadline = time.monotonic() + seconds
    output = {"stdout": bytearray(), "stderr": bytearray()}
    with selectors.DefaultSelector() as sel:
        for name in ("stdout", "stderr"):
            stream = getattr(child, name)
            os.set_blocking(stream.fileno(), False)
            sel.register(stream, selectors.EVENT_READ, name)
        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise subprocess.TimeoutExpired(child.args, seconds)
            events = sel.select(remaining)
            if not events:
                raise subprocess.TimeoutExpired(child.args, seconds)
            for key, _ in events:
                try:
                    chunk = os.read(key.fileobj.fileno(), 65536)
                except BlockingIOError:
                    continue
                if not chunk:
                    sel.unregister(key.fileobj)
                    continue
                destination = output[key.data]
                ensure(len(destination) + len(chunk) <= limit,
                       "QA_CANARY_OUTPUT_TOO_LARGE")
                destination.extend(chunk)
    child.wait(timeout=max(0.001, deadline - time.monotonic()))
    return bytes(output["stdout"]), bytes(output["stderr"])


def qa_canary_check(root: Path, dest: Path, swap_id: str, seconds: int):
    """Owner-invoked offline synthetic canary; never uses a primary browser profile."""
    ensure(1 <= seconds <= 15, "QA_CANARY_TIMEOUT_OUT_OF_RANGE")
    ensure(isinstance(swap_id, str) and
           re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", swap_id) is not None,
           "QA_CANARY_INVALID_SWAP_ID")
    ensure(dest.parent == root and not root.is_symlink() and not dest.is_symlink(),
           "QA_CANARY_UNSAFE_DIRECTORY")
    profile = root / (".qa-canary-" + swap_id)
    env = {"PATH": "/usr/bin:/bin", "HOME": str(profile), "LANG": "C",
           "XDG_CONFIG_HOME": str(profile / "config"),
           "XDG_CACHE_HOME": str(profile / "cache"),
           "XDG_DATA_HOME": str(profile / "data")}
    cmd = [str(dest / "launch.sh"), "--background-test", "--self-test",
           "--shutdown-self-test", "--host-resolver-rules=MAP * ~NOTFOUND",
           "--cgwa-profile-dir=" + str(profile)]
    child = None
    # Existing pinned directory, not a pathname that can be replaced after
    # the QA profile is created. Python uses fd-safe rmtree on this platform.
    ensure(shutil.rmtree.avoids_symlink_attacks, "QA_CANARY_UNSAFE_RMTREE")
    root_fd = open_absolute_directory_no_symlinks(root)
    try:
        held = os.fstat(root_fd)
        named = os.stat(root, follow_symlinks=False)
        ensure(stat.S_ISDIR(held.st_mode) and held.st_uid == os.getuid() and
               not (held.st_mode & 0o022) and
               (held.st_dev, held.st_ino) == (named.st_dev, named.st_ino),
               "QA_CANARY_UNSAFE_DIRECTORY")
        os.mkdir(profile.name, mode=0o700, dir_fd=root_fd)
        # Bind every child-visible profile path to this held owner directory,
        # never to the replaceable lexical root. The child inherits root_fd.
        profile_bound = Path(f"/proc/self/fd/{root_fd}") / profile.name
        env.update({"HOME": str(profile_bound),
                    "XDG_CONFIG_HOME": str(profile_bound / "config"),
                    "XDG_CACHE_HOME": str(profile_bound / "cache"),
                    "XDG_DATA_HOME": str(profile_bound / "data")})
        cmd[-1] = "--cgwa-profile-dir=" + str(profile_bound)
    except BaseException:
        os.close(root_fd)
        raise
    try:
        # Open the candidate directory and launcher without following leaf
        # symlinks. Execute the same checked inode, not a reopened pathname.
        # This is owner-invoked fixture QA, not a sandbox for hostile code.
        directory_fd = os.open(dest.name, os.O_RDONLY | os.O_DIRECTORY |
                               os.O_NOFOLLOW, dir_fd=root_fd)
        try:
            directory_info = os.fstat(directory_fd)
            ensure(directory_info.st_uid == os.getuid() and
                   not (directory_info.st_mode & 0o022),
                   "QA_CANARY_UNSAFE_DIRECTORY")
            launcher_fd = os.open("launch.sh", os.O_RDONLY | os.O_NOFOLLOW |
                                  os.O_NONBLOCK, dir_fd=directory_fd)
            try:
                launcher_info = os.fstat(launcher_fd)
                ensure(stat.S_ISREG(launcher_info.st_mode) and
                       launcher_info.st_uid == os.getuid() and
                       launcher_info.st_mode & stat.S_IXUSR and
                       not (launcher_info.st_mode & 0o6022),
                       "QA_CANARY_UNSAFE_LAUNCHER")
                cmd[0] = f"/proc/self/fd/{launcher_fd}"
                child = subprocess.Popen(
                    cmd, executable=f"/proc/self/fd/{launcher_fd}",
                    pass_fds=(launcher_fd, root_fd), cwd=profile_bound, env=env,
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    start_new_session=True)
            finally:
                os.close(launcher_fd)
        finally:
            os.close(directory_fd)
        try:
            output, errors = capture_bounded_qa_output(child, seconds)
        except subprocess.TimeoutExpired as exc:
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            child.wait(timeout=5)
            raise InstallError("QA_CANARY_TIMEOUT") from exc
        ensure(child.returncode == 0, "QA_CANARY_FAILED_EXIT")
        required = (b"CGWA_SELFTEST PASS", b"CGWA_LAST_TAB_SELFTEST PASS",
                    b"CGWA_UI_TAB_CLOSE_SELFTEST PASS")
        ensure(errors is not None and all(marker in errors for marker in required),
               "QA_CANARY_MISSING_SELFTEST_MARKER")
        # R105: positive markers and a zero parent exit cannot override
        # fatal CEF child diagnostics in either captured output stream.
        fatal = re.compile(
            rb"FATAL|SIGABRT|SIGSEGV|segfault|segmentation fault|aborted|"
            rb"stack smashing detected|stack buffer overflow|AddressSanitizer|"
            rb"ThreadSanitizer|GPU process isn.t usable", re.IGNORECASE)
        ensure(not fatal.search((output or b"") + errors),
               "QA_CANARY_FATAL_OUTPUT")
        # A CEF fatal may exist only in the isolated Chromium debug log.
        # Reject unsafe or oversized logs, never echo raw private diagnostics.
        log_path = profile_bound / "chrome_debug.log"
        if os.path.lexists(log_path):
            fd = os.open(log_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as log_file:
                info = os.fstat(log_file.fileno())
                ensure(stat.S_ISREG(info.st_mode) and info.st_size <= 8 * 1024 * 1024,
                       "QA_CANARY_LOG_UNAVAILABLE")
                log_data = log_file.read(8 * 1024 * 1024 + 1)
            ensure(len(log_data) <= 8 * 1024 * 1024,
                   "QA_CANARY_LOG_UNAVAILABLE")
            ensure(not fatal.search(log_data), "QA_CANARY_FATAL_LOG")
    finally:
        try:
            if child is not None:
                # Terminate the isolated process group even after success.
                try:
                    os.killpg(child.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                child.wait(timeout=5)
                for stream in (child.stdout, child.stderr):
                    if stream is not None:
                        stream.close()
            # Never resolve root/profile by name for recursive cleanup: this
            # exact fd still references the original owner-validated inode.
            # Python 3.10 lacks rmtree(dir_fd=...), added in 3.11. Linux
            # /proc/self/fd pins the parent inode and preserves stdlib's
            # symlink-resistant fd walker without a custom recursive deleter.
            shutil.rmtree(f"/proc/self/fd/{root_fd}/{profile.name}")
            os.fsync(root_fd)
        finally:
            os.close(root_fd)


def contents(src: Path, helper: Path, *, dir_fd: int | None = None):
    """Manifest fd-bound regular files, including the untrusted source root.

    Caller-supplied absolute source paths are opened one component at a time;
    a replaced ancestor may never redirect a manifest read to foreign files.
    Staging passes its already-opened and pinned source directory FD.
    Both modes enumerate the literal current directory relative to a held FD.
    """
    entries = []
    source_fd = None
    if dir_fd is None:
        source_fd = open_absolute_directory_no_symlinks(src)
    else:
        # A supplied directory FD already identifies the exact manifest root.
        # Never silently ignore a caller-supplied path beside that descriptor.
        ensure(src == Path("."), "UNSAFE_MANIFEST_WALK_ROOT")
    walk_dir_fd = source_fd if source_fd is not None else dir_fd
    try:
        for location, directories, filenames, parent_fd in os.fwalk(
                ".", topdown=True, follow_symlinks=False,
                onerror=raise_walk_error, dir_fd=walk_dir_fd):
            prefix = Path(location).relative_to(".")
            for name in sorted(set(directories + filenames)):
                rel = (prefix / name).as_posix()
                metadata = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
                if stat.S_ISLNK(metadata.st_mode):
                    # Sole accepted link: the approved root-owned sandbox
                    # helper, resolved from the actual held parent inode.
                    link = os.readlink(name, dir_fd=parent_fd)
                    if os.path.isabs(link):
                        resolved = Path(os.path.realpath(link))
                    else:
                        actual_parent = os.readlink(f"/proc/self/fd/{parent_fd}")
                        resolved = Path(os.path.realpath(os.path.join(actual_parent, link)))
                    ensure(rel == "chrome-sandbox" and resolved == helper,
                           "PAYLOAD_SYMLINK_REFUSED:" + rel)
                    entries.append(rel + "|" + sha256(helper))
                    continue
                if stat.S_ISDIR(metadata.st_mode):
                    ensure(rel != "chrome-sandbox", "PAYLOAD_UNEXPECTED_ENTRY")
                    continue
                ensure(stat.S_ISREG(metadata.st_mode), "PAYLOAD_UNEXPECTED_ENTRY")
                digest = hashlib.sha256()
                with os.fdopen(os.open(name, os.O_RDONLY | os.O_NOFOLLOW |
                                       os.O_NONBLOCK, dir_fd=parent_fd), "rb") as f:
                    info = os.fstat(f.fileno())
                    ensure(stat.S_ISREG(info.st_mode), "PAYLOAD_NOT_REGULAR_FILE")
                    ensure(info.st_size < 4_000_000_000, "PAYLOAD_FILE_TOO_LARGE")
                    total = 0
                    for part in iter(lambda: f.read(1024 * 1024), b""):
                        total += len(part)
                        ensure(total < 4_000_000_000, "PAYLOAD_FILE_TOO_LARGE")
                        digest.update(part)
                entries.append(rel + "|" + digest.hexdigest())
    finally:
        if source_fd is not None:
            os.close(source_fd)
    return sorted(entries)


def copy_payload_file(source, destination, *, source_dir_fd=None, dest_dir_fd=None):
    """Copy only regular contents through pinned parent directory descriptors."""
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
    with os.fdopen(os.open(source, flags, dir_fd=source_dir_fd), "rb") as src:
        info = os.fstat(src.fileno())
        ensure(stat.S_ISREG(info.st_mode), "PAYLOAD_NOT_REGULAR_FILE")
        limit = 4_000_000_000
        ensure(info.st_size < limit, "PAYLOAD_FILE_TOO_LARGE")
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        with os.fdopen(os.open(destination, flags, 0o600, dir_fd=dest_dir_fd), "wb") as dst:
            total = 0
            for chunk in iter(lambda: src.read(1024 * 1024), b""):
                total += len(chunk)
                ensure(total < limit, "PAYLOAD_FILE_TOO_LARGE")
                dst.write(chunk)
            dst.flush()
            # Preserve executable bits and timestamps, never set-ID bits.
            os.fchmod(dst.fileno(), stat.S_IMODE(info.st_mode) & 0o777)
            os.utime(dst.fileno(), ns=(info.st_atime_ns, info.st_mtime_ns))
    return destination


def copy_payload_directory(source: Path, stage: Path, helper: Path,
                           *, destination_parent_fd: int | None = None):
    """Traverse immutable held directories; refuse a late symlink parent swap.

    Each source child is opened relative to its already checked parent FD.
    Destination opens use another held FD beneath the private staging root.
    """
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW

    def walk(source_fd: int, dest_fd: int, top_level: bool):
        with os.scandir(source_fd) as items:
            for item in items:
                name = item.name
                ensure(name not in (".", "..") and os.sep not in name,
                       "PAYLOAD_BAD_ENTRY_NAME")
                entry = os.stat(name, dir_fd=source_fd, follow_symlinks=False)
                if top_level and name == "chrome-sandbox":
                    os.symlink(os.fspath(helper), name, dir_fd=dest_fd)
                elif stat.S_ISREG(entry.st_mode):
                    copy_payload_file(name, name, source_dir_fd=source_fd,
                                      dest_dir_fd=dest_fd)
                elif stat.S_ISDIR(entry.st_mode):
                    next_source = os.open(name, directory_flags, dir_fd=source_fd)
                    next_dest = None
                    try:
                        info = os.fstat(next_source)
                        ensure(stat.S_ISDIR(info.st_mode), "PAYLOAD_BAD_DIRECTORY")
                        os.mkdir(name, mode=0o700, dir_fd=dest_fd)
                        next_dest = os.open(name, directory_flags, dir_fd=dest_fd)
                        walk(next_source, next_dest, False)
                        os.fchmod(next_dest, stat.S_IMODE(info.st_mode) & 0o777)
                        os.utime(next_dest, ns=(info.st_atime_ns, info.st_mtime_ns))
                    finally:
                        if next_dest is not None:
                            os.close(next_dest)
                        os.close(next_source)
                else:
                    raise InstallError("PAYLOAD_BAD_TOP_LEVEL_TYPE" if top_level
                                       else "PAYLOAD_UNEXPECTED_ENTRY")

    # The payload root itself must use pinned component-relative opens. A
    # direct os.open(source, O_NOFOLLOW) does not protect ancestor symlinks.
    source_fd = open_absolute_directory_no_symlinks(source)
    try:
        # Standalone copy callers also need ancestor-safe stage custody.
        # A leaf O_NOFOLLOW does not reject a symlink-swapped parent.
        stage_fd = (open_absolute_directory_no_symlinks(stage)
                    if destination_parent_fd is None else
                    os.open(stage.name, directory_flags, dir_fd=destination_parent_fd))
        try:
            walk(source_fd, stage_fd, True)
        finally:
            os.close(stage_fd)
    finally:
        os.close(source_fd)


def owned_version_directory(root: Path, target: str) -> bool:
    """Recognize an installer-created local version; not publisher authentication."""
    match = re.fullmatch(
        r"v([0-9]+\.[0-9]+\.[0-9]+(?:-rc\.[0-9]+)?)-([0-9a-f]{12})", target)
    if not match:
        return False
    # Pin both directories and read metadata through the same regular-file
    # descriptor checked below. Never reopen a pathname after checking it.
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    root_fd = version_fd = None
    try:
        root_fd = open_absolute_directory_no_symlinks(root)
        version_fd = os.open(target, flags, dir_fd=root_fd)
        for name in ("chatgpt-cef-v2", "launch.sh", "product-install.json"):
            entry = os.stat(name, dir_fd=version_fd, follow_symlinks=False)
            if not stat.S_ISREG(entry.st_mode):
                return False
        fd = os.open("product-install.json",
                     os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                     dir_fd=version_fd)
        with os.fdopen(fd, "rb") as metadata:
            entry = os.fstat(metadata.fileno())
            if not stat.S_ISREG(entry.st_mode) or entry.st_size > 4096:
                return False
            raw = metadata.read(4097)
            if len(raw) > 4096:
                return False
            info = json.loads(raw.decode("utf-8"))
    except (OSError, UnicodeError, ValueError):
        return False
    finally:
        if version_fd is not None:
            os.close(version_fd)
        if root_fd is not None:
            os.close(root_fd)
    if not isinstance(info, dict):
        return False
    digest = info.get("manifestSha256")
    return (type(info.get("schema")) is int and info["schema"] == 1 and
            info.get("version") == match.group(1) and
            info.get("automaticUpdate") is False and isinstance(digest, str) and
            re.fullmatch(r"[0-9a-f]{64}", digest) is not None and
            digest.startswith(match.group(2)))


def validate_install_namespace(selected_root: Path, fixture: Path) -> Path:
    """Return only a canonical path in the owner app or pinned QA namespace.

    Normalize first, then compare complete directory prefixes with a path
    separator. That keeps lookalike siblings, traversal and ancestor symlink
    redirects outside the write boundary. No filesystem mutation occurs here.
    This only controls the install destination, not publisher provenance.
    """
    owner_data = (Path(pwd.getpwuid(os.getuid()).pw_dir).resolve(strict=True) /
                  ".local" / "share" / "chatgpt-cef-v2")
    qa_root = fixture.resolve(strict=False)
    normalized = os.path.realpath(os.fspath(selected_root))
    owner = os.fspath(owner_data)
    qa = os.fspath(qa_root)
    if not (normalized == owner or normalized.startswith(owner + os.sep) or
            normalized.startswith(qa + os.sep)):
        raise InstallError("INSTALL_ROOT_OUTSIDE_PRIVATE_SCOPE")
    return Path(normalized)



def assert_unredirected_install_root(root: Path) -> None:
    """Refuse a late symlink/ancestor redirect before any installer mutation.

    This closes the deterministic post-validation alias window. It does not
    claim continuous path custody during the subsequent transaction.
    """
    ensure(not root.is_symlink() and
           os.path.realpath(os.fspath(root)) == os.fspath(root),
           "INSTALL_ROOT_REDIRECTED_AFTER_PREFLIGHT")


def validate_pinned_install_root(root: Path, root_fd: int, lock_fd: int):
    """Bind a write stage to the inode that owns the already-flocked lock."""
    assert_unredirected_install_root(root)
    actual = os.fstat(root_fd)
    named = root.stat(follow_symlinks=False)
    held_lock = os.fstat(lock_fd)
    named_lock = os.stat(".swap.lock", dir_fd=root_fd, follow_symlinks=False)
    ensure(stat.S_ISDIR(actual.st_mode) and actual.st_uid == os.getuid() and
           not (actual.st_mode & 0o022) and
           (actual.st_dev, actual.st_ino) == (named.st_dev, named.st_ino) and
           stat.S_ISREG(named_lock.st_mode) and
           (held_lock.st_dev, held_lock.st_ino) ==
           (named_lock.st_dev, named_lock.st_ino) and
           held_lock.st_nlink == 1 and named_lock.st_nlink == 1,
           "LOCKED_INSTALL_ROOT_REPLACED")


def open_pinned_install_root(root: Path, lock_fd: int) -> int:
    """Return an owned root directory descriptor after identity verification."""
    assert_unredirected_install_root(root)
    fd = open_absolute_directory_no_symlinks(root)
    try:
        validate_pinned_install_root(root, fd, lock_fd)
    except Exception:
        os.close(fd)
        raise
    return fd


def write_new_stage_text(stage_fd: int, name: str, contents: str, mode: int):
    """Create the exact staged file under its held parent, never a pathname."""
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                 mode, dir_fd=stage_fd)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(contents)
        os.fchmod(f.fileno(), mode)


def locked_symlink(root: Path, lock_fd: int, target: str, name: str):
    """Create a pointer only under the inode that owns the live flock."""
    fd = open_pinned_install_root(root, lock_fd)
    try:
        ensure(isinstance(name, str) and
               re.fullmatch(r"[A-Za-z0-9._-]{1,120}", name) and
               name not in (".", ".."), "UNSAFE_POINTER_NAME")
        os.symlink(target, name, dir_fd=fd)
        os.fsync(fd)
        validate_pinned_install_root(root, fd, lock_fd)
    finally:
        os.close(fd)


def locked_replace(root: Path, lock_fd: int, source: str, target: str):
    """Atomically replace a pointer within one held, no-follow directory."""
    fd = open_pinned_install_root(root, lock_fd)
    try:
        for name in (source, target):
            ensure(isinstance(name, str) and
                   re.fullmatch(r"[A-Za-z0-9._-]{1,120}", name) and
                   name not in (".", ".."), "UNSAFE_POINTER_NAME")
        os.rename(source, target, src_dir_fd=fd, dst_dir_fd=fd)
        os.fsync(fd)
        validate_pinned_install_root(root, fd, lock_fd)
    finally:
        os.close(fd)


def install(args):
    # Bound attacker-controlled version length before regex or filesystem work.
    ensure(isinstance(args.version, str) and 1 <= len(args.version) <= 64 and
           re.fullmatch(r"[0-9]{1,20}\.[0-9]{1,20}\.[0-9]{1,20}(?:-rc\.[0-9]{1,20})?", args.version) is not None,
           "INVALID_VERSION")
    # Check the requested write namespace BEFORE accessing an untrusted payload
    # or hashing a sandbox helper. A denied root must cause zero payload reads.
    lexical_root = Path(os.path.abspath(args.install_root))
    real_root = lexical_root.resolve(strict=False)
    fixture = (Path(__file__).resolve().parents[1] /
               "test" / "linux-swap-fixture-r1").resolve(strict=False)
    # Preserve the original INVALID_SOURCE_ROOT priority for aliases whose
    # resolved install target is inside the source payload. Path normalization
    # here reads directory metadata only; no candidate file contents are read.
    source_preflight = Path(args.source).resolve(strict=False)
    if real_root == source_preflight or real_root.is_relative_to(source_preflight):
        raise InstallError("INVALID_SOURCE_ROOT")
    if args.fault != "None":
        ensure(real_root.is_relative_to(fixture) and real_root != fixture,
               "PUBLIC_FAULT_INJECTION_FORBIDDEN")
    if getattr(args, "qa_canary", False):
        ensure(real_root.is_relative_to(fixture) and real_root != fixture,
               "PUBLIC_QA_CANARY_FORBIDDEN")
    ensure(not lexical_root.is_symlink(), "SYMLINK_INSTALL_ROOT_REJECTED")
    for ancestor in lexical_root.parents:
        ensure(not ancestor.is_symlink(), "INSTALL_ROOT_ANCESTOR_SYMLINK_REFUSED")
    # Subsequent filesystem reads/writes MUST use the returned canonical
    # allowlisted path, never the original caller-selected lexical spelling.
    root = validate_install_namespace(real_root, fixture)
    # The original lexical candidate can change after namespace validation.
    # Refuse a redirect before even reading caller-supplied source/helper paths.
    assert_unredirected_install_root(root)

    source = Path(args.source).resolve(strict=True)
    helper = Path(args.trusted_sandbox).resolve(strict=True)
    ensure(source.is_dir() and source != real_root and
           not real_root.is_relative_to(source), "INVALID_SOURCE_ROOT")
    if getattr(args, "qa_canary", False):
        # A synthetic canary must execute only source belonging to the same
        # private QA fixture case, never an arbitrary user-supplied payload.
        ensure(source.is_relative_to(fixture) and source.parent == real_root.parent,
               "PRIVATE_QA_SOURCE_SCOPE_REQUIRED")
    ensure((source / "chatgpt-cef-v2").is_file() and
           os.access(source / "chatgpt-cef-v2", os.X_OK), "BROWSER_EXE_MISSING")
    ensure((source / "chrome-sandbox").is_file(), "BROWSER_SANDBOX_MISSING")
    sandbox_payload = source / "chrome-sandbox"
    if sandbox_payload.is_symlink():
        ensure(sandbox_payload.resolve(strict=True) == helper,
               "SANDBOX_PAYLOAD_HASH_MISMATCH")
        sandbox_payload = helper
    ensure(sha256(sandbox_payload) == sha256(helper),
           "SANDBOX_PAYLOAD_HASH_MISMATCH")
    hs = helper.stat()
    ensure(hs.st_uid == 0 and stat.S_IMODE(hs.st_mode) == 0o4755 and
           stat.S_ISREG(hs.st_mode), "SANDBOX_TRUST_ROOT_MISSING")
    # Re-check after payload provenance validation, immediately before write.
    assert_unredirected_install_root(root)
    # Both creation and opening must traverse each component via held
    # O_NOFOLLOW parent FDs. A check-then-Path.mkdir/open(root) can otherwise
    # create a directory or lock in a swapped ancestor's external target.
    root_fd = open_absolute_directory_no_symlinks(root, create=True)
    try:
        assert_unredirected_install_root(root)
        actual = os.fstat(root_fd)
        named = root.stat(follow_symlinks=False)
        ensure(stat.S_ISDIR(actual.st_mode) and
               (actual.st_dev, actual.st_ino) == (named.st_dev, named.st_ino) and
               actual.st_uid == os.getuid() and not(actual.st_mode & 0o022),
               "UNSAFE_INSTALL_ROOT")
        lock_path = root / ".swap.lock"
        ensure(not lock_path.is_symlink(), "LOCK_SYMLINK_REFUSED")
        lock_fd = os.open(".swap.lock", os.O_CREAT | os.O_RDWR |
                          os.O_NOFOLLOW, 0o600, dir_fd=root_fd)
    finally:
        os.close(root_fd)
    with os.fdopen(lock_fd, "a+b") as lock:
        lock_stat = os.fstat(lock.fileno())
        ensure(stat.S_ISREG(lock_stat.st_mode) and lock_stat.st_uid == os.getuid() and
               lock_stat.st_nlink == 1 and
               (lock_stat.st_mode & 0o077) == 0, "UNSAFE_INSTALL_LOCK")
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise InstallError("CONCURRENT_INSTALL_LOCKED") from exc
        current = root / "current"
        # Recover only a precisely identifiable interrupted old-pointer rename.
        # A normal successful swap has no pending marker; ambiguous or forged
        # markers fail closed instead of guessing which version is trusted.
        if not os.path.lexists(current):
            incomplete = sorted(root.glob("current.pending-*"))
            if incomplete:
                ensure(len(incomplete) == 1, "INTERRUPTED_SWAP_AMBIGUOUS")
                pending_marker = incomplete[0]
                suffix = pending_marker.name.removeprefix("current.pending-")
                recovered = root / ("current.rollback-" + suffix)
                ensure(pending_marker.is_symlink() and recovered.is_symlink(),
                       "INTERRUPTED_SWAP_NO_RECOVERABLE_BASELINE")
                pending_target = os.readlink(pending_marker)
                old_target = os.readlink(recovered)
                for target in (pending_target, old_target):
                    ensure(owned_version_directory(root, target),
                           "INTERRUPTED_SWAP_INVALID_TARGET")
                locked_replace(root, lock.fileno(), recovered.name, current.name)
        previous = None
        if os.path.lexists(current):
            ensure(current.is_symlink(), "CURRENT_NOT_SYMLINK")
            target = os.readlink(current)
            ensure(owned_version_directory(root, target),
                   "CURRENT_TARGET_NOT_OWNED")
            previous = target
        entries = contents(source, helper)
        manifest_hash = hashlib.sha256("\n".join(entries).encode()).hexdigest()
        stem = "v" + args.version + "-" + manifest_hash[:12]
        dest = root / stem
        stage = root / (".stage-" + stem)
        swap_id = hashlib.sha256((args.version + "\0" + manifest_hash).encode()).hexdigest()[:12]
        pending = root / ("current.pending-" + swap_id)
        rollback = root / ("current.rollback-" + swap_id)
        failed = root / ("current.failed-" + swap_id)
        for p in (dest, stage, pending, rollback, failed):
            ensure(not os.path.lexists(p), "VERSION_OR_SWAP_PATH_ALREADY_EXISTS")
        # Stage all writes beneath the *held* inode that owns the flock.
        # A same-UID actor renaming the root pathname cannot redirect payload.
        root_stage_fd = open_pinned_install_root(root, lock.fileno())
        try:
            os.mkdir(stage.name, mode=0o700, dir_fd=root_stage_fd)
            try:
                copy_payload_directory(source, stage, helper,
                                       destination_parent_fd=root_stage_fd)
                validate_pinned_install_root(root, root_stage_fd, lock.fileno())
                stage_fd = os.open(stage.name, os.O_RDONLY | os.O_DIRECTORY |
                                   os.O_NOFOLLOW, dir_fd=root_stage_fd)
                try:
                    ensure(contents(Path("."), helper, dir_fd=stage_fd)
                           == entries, "PAYLOAD_COPY_HASH_MISMATCH")
                    write_new_stage_text(stage_fd, "product-install.json",
                        json.dumps({"schema": 1, "version": args.version,
                                    "manifestSha256": manifest_hash,
                                    "installedAt": datetime.now(timezone.utc).isoformat(),
                                    "automaticUpdate": False}, sort_keys=True) + "\n",
                        0o600)
                    exe_hash = sha256("chatgpt-cef-v2", dir_fd=stage_fd)
                    helper_hash = sha256(helper)
                    launcher_text = (
                        "#!/bin/sh\nset -eu\n"
                        "BIN=$(dirname \"$(realpath \"$0\")\")/chatgpt-cef-v2\n"
                        "SANDBOX=$(dirname \"$(realpath \"$0\")\")/chrome-sandbox\n"
                        f"test \"$(sha256sum \"$BIN\" | cut -d ' ' -f1)\" = {shlex.quote(exe_hash)} || exit 23\n"
                        f"test \"$(sha256sum \"$SANDBOX\" | cut -d ' ' -f1)\" = {shlex.quote(helper_hash)} || exit 24\n"
                        "test \"$(stat -Lc '%u:%a' \"$SANDBOX\")\" = 0:4755 || exit 25\n"
                        "exec \"$BIN\" \"$@\"\n")
                    write_new_stage_text(stage_fd, "launch.sh", launcher_text, 0o700)
                finally:
                    os.close(stage_fd)
                sync_payload(Path(stage.name), dir_fd=root_stage_fd)
                validate_pinned_install_root(root, root_stage_fd, lock.fileno())
                os.rename(stage.name, dest.name, src_dir_fd=root_stage_fd,
                          dst_dir_fd=root_stage_fd)
                os.fsync(root_stage_fd)
            except Exception:
                # Keep diagnostic stage in the original locked root only.
                raise
        finally:
            os.close(root_stage_fd)
        locked_symlink(root, lock.fileno(), stem, pending.name)
        moved = False
        try:
            if previous:
                # Preserve the previous pointer as a separate validated alias;
                # never remove the live current link before the atomic replacement.
                locked_symlink(root, lock.fileno(), previous, rollback.name)
                moved = True
            if args.fault == "AfterBaselineMove":
                raise InstallError("QA_FAULT_AFTER_BASELINE_MOVE")
            locked_replace(root, lock.fileno(), pending.name, current.name)
            if args.fault == "AfterCandidateMove":
                raise InstallError("QA_FAULT_AFTER_CANDIDATE_MOVE")
            if getattr(args, "qa_canary", False):
                qa_canary_check(root, dest, swap_id,
                    int(getattr(args, "qa_canary_timeout", 5)))
            ensure(current.is_symlink() and os.readlink(current) == stem,
                   "CURRENT_PROMOTION_VERIFY_FAILED")
        except Exception as exc:
            if moved:
                # Rollback must be one atomic replacement as well. Never move
                # current away first: that would expose a missing-current gap.
                locked_replace(root, lock.fileno(), rollback.name, current.name)
            elif os.path.lexists(current) and current.is_symlink() and os.readlink(current) == stem:
                # Initial installation has no prior version to restore.
                locked_replace(root, lock.fileno(), current.name, failed.name)
            ensure(previous is None or
                   (current.is_symlink() and os.readlink(current) == previous),
                   "ROLLBACK_UNRESOLVED")
            raise InstallError("SWAP_ABORTED_AND_BASELINE_PRESERVED:" + str(exc)) from exc
        # A concurrent rename after a pointer operation must not report PASS.
        checked_fd = open_pinned_install_root(root, lock.fileno())
        os.close(checked_fd)
        return {"status": "PASS", "version": args.version,
                "current": stem, "previous": previous, "manifestSha256": manifest_hash,
                "browserSha256": exe_hash, "automaticUpdate": False}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--source", required=True)
    p.add_argument("--install-root", required=True)
    p.add_argument("--trusted-sandbox", required=True)
    p.add_argument("--version", required=True)
    p.add_argument("--fault", choices=["None", "AfterBaselineMove", "AfterCandidateMove"],
                   default="None")
    p.add_argument("--qa-canary", action="store_true", help="QA fixture only; never enables updates")
    p.add_argument("--qa-canary-timeout", type=int, default=5)
    args = p.parse_args()
    try:
        print(json.dumps(install(args), sort_keys=True))
    except (InstallError, OSError, ValueError) as e:
        print("BROWSER_LINUX_TXN_REFUSED:" + str(e), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
