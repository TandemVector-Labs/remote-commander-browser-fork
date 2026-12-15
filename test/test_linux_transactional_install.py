#!/usr/bin/env python3
"""QA on mock payloads; no production installation, sudo, network, or actual GUI."""
import importlib.util
import io
import multiprocessing
from contextlib import redirect_stderr, redirect_stdout
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
SCRIPT = ROOT / "scripts/linux_transactional_install.py"
TRUSTED = Path(os.environ.get("RC_BROWSER_TEST_APPROVED_SANDBOX",
    "/home/mmz/.local/share/chatgpt-cef-v2/runtime-v0.8.3-rc.2-qa114.3b818244/chrome-sandbox"))

def _run_installer_cli_in_isolated_python(argv, writer):
    """Preserve CLI parsing and process isolation without an unchecked exec argv."""
    output, errors = io.StringIO(), io.StringIO()
    rc = 1
    try:
        spec = importlib.util.spec_from_file_location(
            "transactional_installer_cli_test", SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        old_argv = sys.argv
        try:
            sys.argv = [str(SCRIPT), *argv]
            with redirect_stdout(output), redirect_stderr(errors):
                try:
                    rc = module.main()
                except SystemExit as exc:
                    rc = int(exc.code) if isinstance(exc.code, int) else 1
        finally:
            sys.argv = old_argv
        writer.send((rc, output.getvalue(), errors.getvalue()))
    finally:
        writer.close()


class TestTransactionalLinux(unittest.TestCase):
    def setUp(self):
        if os.environ.get("RC_BROWSER_TEST_APPROVED_SANDBOX"):
            self.assertTrue(TRUSTED.is_file(), "CI trusted fixture missing")
            self.assertEqual(TRUSTED.stat().st_uid, 0, "CI fixture must be root-owned")
            self.assertEqual(TRUSTED.stat().st_mode & 0o7777, 0o4755)
        elif not TRUSTED.is_file() or TRUSTED.stat().st_uid != 0:
            self.skipTest("Trusted SUID sandbox fixture is unavailable")
        parent = HERE / "linux-swap-fixture-r1"
        parent.mkdir(mode=0o700, exist_ok=True)
        self.tmp = Path(tempfile.mkdtemp(prefix="case-", dir=parent))
        self.app = self.tmp / "app"
        self.old = self.payload("old", b"v1")
        self.new = self.payload("new", b"v2")
    def tearDown(self):
        if hasattr(self,"tmp"):
            shutil.rmtree(self.tmp)
    def payload(self, name, data):
        src = self.tmp / ("source-"+name)
        src.mkdir()
        (src / "chatgpt-cef-v2").write_bytes(b"#!/bin/sh\nprintf '" + data + b"\\n'\n")
        (src / "chatgpt-cef-v2").write_bytes(
            (src / "chatgpt-cef-v2").read_bytes() +
            b"printf 'CGWA_SELFTEST PASS\\nCGWA_LAST_TAB_SELFTEST PASS\\nCGWA_UI_TAB_CLOSE_SELFTEST PASS\\n' >&2\n")
        (src / "chatgpt-cef-v2").chmod(0o700)
        (src / "chrome-sandbox").symlink_to(TRUSTED.resolve())
        return src
    def invoke(self, source=None, version="0.8.3-rc.2", fault="None", root=None, trusted=None,
               qa_canary=False, canary_timeout=5):
        args=[sys.executable, str(SCRIPT), "--source", str(source or self.old),
              "--install-root", str(root or self.app), "--trusted-sandbox", str(trusted or TRUSTED),
              "--version", version, "--fault", fault]
        if qa_canary:
            args += ["--qa-canary", "--qa-canary-timeout", str(canary_timeout)]
        # A fresh spawned interpreter preserves independent CLI execution,
        # argparse and return-code semantics without assembling a tainted
        # external process command line from fixture-controlled paths.
        ctx = multiprocessing.get_context("spawn")
        reader, writer = ctx.Pipe(duplex=False)
        worker = ctx.Process(
            target=_run_installer_cli_in_isolated_python, args=(args[2:], writer))
        worker.start()
        writer.close()
        try:
            worker.join(18)
            if worker.is_alive():
                worker.kill()
                worker.join()
                raise TimeoutError("INSTALLER_CLI_FIXTURE_TIMEOUT")
            if not reader.poll(1):
                raise RuntimeError("INSTALLER_CLI_FIXTURE_NO_RESULT")
            rc, output, errors = reader.recv()
            if worker.exitcode != 0:
                raise RuntimeError("INSTALLER_CLI_FIXTURE_EXITED_UNEXPECTEDLY")
            return subprocess.CompletedProcess(args, rc, output, errors)
        finally:
            reader.close()
    def test_cli_adapter_never_executes_untrusted_argv(self):
        # A fixture path may be adversarial; never execute it as a command.
        from unittest.mock import patch
        with patch("subprocess.run", side_effect=AssertionError("UNSAFE_COMMAND_LINE")):
            outcome = self.invoke(version="0.8.1")
        self.assertEqual(outcome.returncode, 0, outcome.stderr)

    def good(self,p):
        self.assertEqual(p.returncode,0,p.stderr)
        return json.loads(p.stdout)
    def target(self):
        return os.readlink(self.app / "current")
    def test_initial_then_side_by_side_and_rollback_pointer(self):
        base=self.good(self.invoke(version="0.8.1"))
        old=self.target()
        self.assertFalse(base["automaticUpdate"])
        next=self.good(self.invoke(source=self.new,version="0.8.3-rc.2"))
        self.assertNotEqual(old,self.target())
        self.assertEqual(next["previous"],old)
        alias=list(self.app.glob("current.rollback-*"))
        self.assertEqual(len(alias),1)
        self.assertEqual(os.readlink(alias[0]),old)
        self.assertTrue((self.app/"current"/"launch.sh").is_file())
        self.assertTrue((self.app/"current"/"product-install.json").is_file())
        self.assertEqual(self.good(self.invoke(source=self.new,version="0.8.5"))["version"],"0.8.5")
    def test_two_faults_restore_exact_pointer(self):
        self.good(self.invoke(version="0.8.1"))
        old=self.target()
        r=self.invoke(source=self.new,version="0.8.2",fault="AfterBaselineMove")
        self.assertEqual(r.returncode,2,r.stdout)
        self.assertIn("SWAP_ABORTED_AND_BASELINE_PRESERVED",r.stderr)
        self.assertEqual(old,self.target())
        r=self.invoke(source=self.new,version="0.8.3",fault="AfterCandidateMove")
        self.assertEqual(r.returncode,2,r.stdout)
        self.assertIn("SWAP_ABORTED_AND_BASELINE_PRESERVED",r.stderr)
        self.assertEqual(old,self.target())
    def test_duplicate_and_unowned_pointer_rejected(self):
        self.good(self.invoke())
        old=self.target()
        r=self.invoke()
        self.assertEqual(r.returncode,2)
        self.assertIn("VERSION_OR_SWAP_PATH_ALREADY_EXISTS",r.stderr)
        self.assertEqual(old,self.target())
        other=self.tmp/"other"
        other.mkdir()
        (other/"current").mkdir()
        r=self.invoke(root=other)
        self.assertEqual(r.returncode,2)
        self.assertIn("CURRENT_NOT_SYMLINK",r.stderr)
    def test_bad_sandbox_and_public_fault_injection(self):
        fake=self.tmp/"badhelper"
        fake.write_bytes(b"fake")
        bad=self.invoke(trusted=fake)
        self.assertEqual(bad.returncode,2)
        self.assertIn("SANDBOX_PAYLOAD_HASH_MISMATCH",bad.stderr)
        # Must reject any deliberate fault outside strictly private fixture root.
        with tempfile.TemporaryDirectory() as d:
            outside=self.invoke(root=Path(d)/"app",fault="AfterBaselineMove")
            self.assertEqual(outside.returncode,2)
            self.assertIn("PUBLIC_FAULT_INJECTION_FORBIDDEN",outside.stderr)
    def test_oversized_numeric_version_rejected_before_root_creation(self):
        # Numeric components are syntactically valid but unbounded input is not.
        value = ("9" * 128) + ".0.0"
        result = self.invoke(version=value)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("INVALID_VERSION", result.stderr)
        self.assertFalse(self.app.exists())

    def test_numeric_component_bounds_reject_oversized_component(self):
        # Even a sub-64-character CLI version must have bounded numeric parts.
        for value in (("9" * 21) + ".0.0", "0." + ("9" * 21) + ".0",
                      "0.0.0-rc." + ("9" * 21)):
            result = self.invoke(version=value)
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn("INVALID_VERSION", result.stderr)
            self.assertFalse(self.app.exists())

    def test_path_escape_and_non_owned_current_rejected(self):
        self.good(self.invoke())
        old=self.target()
        bad=self.invoke(version="../../evil")
        self.assertEqual(bad.returncode,2)
        self.assertIn("INVALID_VERSION",bad.stderr)
        outside=self.tmp/"outside"
        outside.mkdir()
        other=self.tmp/"another"
        other.mkdir()
        (other/"current").symlink_to(outside)
        x=self.invoke(root=other)
        self.assertEqual(x.returncode,2)
        self.assertIn("CURRENT_TARGET_NOT_OWNED",x.stderr)
        self.assertEqual(old,self.target())
    def test_unknown_current_version_directory_rejected(self):
        self.good(self.invoke(version="0.8.1"))
        rogue = self.app / "v-unknown-local-dir"
        rogue.mkdir()
        (self.app / "current").unlink()
        (self.app / "current").symlink_to(rogue.name)
        attempt = self.invoke(source=self.new, version="0.8.2")
        self.assertEqual(attempt.returncode, 2, attempt.stdout)
        self.assertIn("CURRENT_TARGET_NOT_OWNED", attempt.stderr)
        self.assertEqual(self.target(), rogue.name)

    def test_current_version_shaped_directory_without_manifest_rejected(self):
        self.good(self.invoke(version="0.8.1"))
        rogue = self.app / "v0.8.2-aaaaaaaaaaaa"
        rogue.mkdir()
        (self.app / "current").unlink()
        (self.app / "current").symlink_to(rogue.name)
        attempt = self.invoke(source=self.new, version="0.8.3")
        self.assertEqual(attempt.returncode, 2, attempt.stdout)
        self.assertIn("CURRENT_TARGET_NOT_OWNED", attempt.stderr)
        self.assertEqual(self.target(), rogue.name)

    def test_current_version_directory_symlink_alias_refused(self):
        self.good(self.invoke(version="0.8.1"))
        valid_version = self.target()
        (self.app / "v-alias").symlink_to(valid_version, target_is_directory=True)
        (self.app / "current").unlink()
        (self.app / "current").symlink_to("v-alias")
        rejected = self.invoke(source=self.new, version="0.8.2")
        self.assertEqual(rejected.returncode, 2, rejected.stdout)
        self.assertIn("CURRENT_TARGET_NOT_OWNED", rejected.stderr)
        self.assertEqual(self.target(), "v-alias")

    def test_regular_install_ancestor_symlink_rejected_before_mutation(self):
        parent = self.tmp / "real-parent"
        parent.mkdir()
        alias = self.tmp / "linked-parent"
        alias.symlink_to(parent, target_is_directory=True)
        rejected = self.invoke(root=alias / "app")
        self.assertEqual(rejected.returncode, 2, rejected.stderr)
        self.assertIn("INSTALL_ROOT_ANCESTOR_SYMLINK_REFUSED", rejected.stderr)
        self.assertFalse((parent / "app").exists())

    def test_arbitrary_payload_symlink_rejected(self):
        (self.new/"escape").symlink_to(Path("/etc/hosts"))
        x=self.invoke(source=self.new)
        self.assertEqual(x.returncode,2)
        self.assertIn("PAYLOAD_SYMLINK_REFUSED",x.stderr)
    def test_manifest_parent_swap_never_hashes_external_contents(self):
        from unittest import mock
        spec = importlib.util.spec_from_file_location("txn_manifest_parent", SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        source = self.new
        nested = source / "nested-manifest"
        nested.mkdir()
        (nested / "record.txt").write_bytes(b"approved")
        outside = self.tmp / "unapproved-private-data"
        outside.mkdir()
        (outside / "record.txt").write_bytes(b"UNAPPROVED_PRIVATE_SENTINEL")
        original_link, original_stat = Path.is_symlink, os.stat
        swapped = False
        def swap_now():
            nonlocal swapped
            if not swapped:
                nested.rename(self.tmp / "detached-manifest")
                nested.symlink_to(outside, target_is_directory=True)
                swapped = True
        def intercepted_link(path):
            result = original_link(path)
            if path == nested:
                swap_now()
            return result
        def intercepted_stat(path, *args, **kwargs):
            if path == "nested-manifest" and kwargs.get("dir_fd") is not None:
                swap_now()
            return original_stat(path, *args, **kwargs)
        with mock.patch.object(Path, "is_symlink", new=intercepted_link), mock.patch(
                "os.stat", side_effect=intercepted_stat):
            with self.assertRaises((module.InstallError, OSError)):
                module.contents(source, TRUSTED.resolve())
        self.assertTrue(swapped, "MANIFEST_RACE_HOOK_NOT_EXERCISED")

    def test_postlock_replaced_directory_cannot_forge_installer_lock(self):
        from argparse import Namespace
        from unittest import mock
        spec = importlib.util.spec_from_file_location("root_lock_under_test", SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        original = module.open_pinned_install_root
        detached = self.tmp / "previous-locked-root"
        triggered = []
        def replace_root_with_owned_directory(root, lock_fd):
            root.rename(detached)
            root.mkdir(mode=0o700)
            (root / ".swap.lock").write_bytes(b"forged same-user lock")
            triggered.append(True)
            return original(root, lock_fd)
        with mock.patch.object(module, "open_pinned_install_root",
                               side_effect=replace_root_with_owned_directory):
            with self.assertRaisesRegex(module.InstallError,
                                        "LOCKED_INSTALL_ROOT_REPLACED"):
                module.install(Namespace(source=str(self.old),
                    install_root=str(self.app), trusted_sandbox=str(TRUSTED),
                    version="0.8.1", fault="None", qa_canary=False))
        self.assertEqual(triggered, [True])
        self.assertTrue(detached.is_dir())
        self.assertEqual(sorted(p.name for p in self.app.iterdir()),
                         [".swap.lock"])
        self.assertFalse(list(self.app.glob(".stage-*")))

    def test_pending_pointer_root_swap_never_writes_outside(self):
        from argparse import Namespace
        from unittest import mock
        spec = importlib.util.spec_from_file_location("pending_swap_under_test", SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        original = os.symlink
        detached = self.tmp / "detached-pointer-root"
        triggered = []
        with tempfile.TemporaryDirectory(prefix="rc-pointer-external-") as outside:
            external = Path(outside) / "target"
            external.mkdir()
            def swap_during_pending(target, link_name, *args, **kwargs):
                if Path(link_name).name.startswith("current.pending-") and not triggered:
                    self.app.rename(detached)
                    original(external, self.app, target_is_directory=True)
                    triggered.append(True)
                return original(target, link_name, *args, **kwargs)
            with mock.patch("os.symlink", side_effect=swap_during_pending):
                with self.assertRaises((module.InstallError, OSError)):
                    module.install(Namespace(source=str(self.old),
                        install_root=str(self.app), trusted_sandbox=str(TRUSTED),
                        version="0.8.1", fault="None", qa_canary=False))
            self.assertEqual(triggered, [True])
            self.assertEqual(list(external.iterdir()), [],
                             "POINTER_WRITE_ESCAPED_AFTER_ROOT_SWAP")
            self.assertTrue(detached.is_dir())

    def test_postlock_root_swap_never_writes_external_stage(self):
        from argparse import Namespace
        from unittest import mock
        spec = importlib.util.spec_from_file_location("root_swap_under_test", SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        original = module.copy_payload_directory
        moved = self.tmp / "detached-owner-root"
        triggered = []
        with tempfile.TemporaryDirectory(prefix="rc-root-swap-outside-") as outside:
            external = Path(outside) / "target"
            external.mkdir()
            def swap_before_copy(source, stage, helper, **kwargs):
                self.app.rename(moved)
                (external / stage.name).mkdir()
                self.app.symlink_to(external, target_is_directory=True)
                triggered.append(True)
                return original(source, stage, helper, **kwargs)
            with mock.patch.object(module, "copy_payload_directory",
                                   side_effect=swap_before_copy):
                with self.assertRaises((module.InstallError, OSError)):
                    module.install(Namespace(source=str(self.old),
                        install_root=str(self.app), trusted_sandbox=str(TRUSTED),
                        version="0.8.1", fault="None", qa_canary=False))
            self.assertEqual(triggered, [True])
            outside_files = [f for f in external.rglob("*") if f.is_file()]
            self.assertEqual(outside_files, [],
                             "WRITE_ESCAPED_AFTER_ROOT_PARENT_SWAP")
            self.assertTrue(moved.is_dir())

    def test_source_manifest_parent_redirect_rejected_before_hashing(self):
        spec = importlib.util.spec_from_file_location("txn_manifest_source_root", SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        source_parent = self.tmp / "manifest-source-parent"
        source_parent.mkdir(mode=0o700)
        selected = source_parent / "source"
        selected.mkdir(mode=0o700)
        (selected / "approved.txt").write_bytes(b"APPROVED")
        foreign_parent = self.tmp / "manifest-external-parent"
        foreign_parent.mkdir(mode=0o700)
        (foreign_parent / "source").mkdir(mode=0o700)
        secret = foreign_parent / "source" / "private.txt"
        marker = b"FOREIGN_MANIFEST_HASH_MUST_NOT_BE_READ"
        secret.write_bytes(marker)
        # Neither fixture has a chrome-sandbox link; helper path is unused.
        approved = module.contents(selected, Path("/dev/null"))
        self.assertTrue(any(line.startswith("approved.txt|") for line in approved))
        detached = self.tmp / "manifest-source-detached"
        source_parent.rename(detached)
        source_parent.symlink_to(foreign_parent, target_is_directory=True)
        try:
            with self.assertRaises((module.InstallError, OSError)):
                module.contents(selected, Path("/dev/null"))
        finally:
            source_parent.unlink()
            detached.rename(source_parent)
        self.assertEqual(secret.read_bytes(), marker)

    def test_manifest_held_fd_rejects_any_alternate_walk_root(self):
        spec = importlib.util.spec_from_file_location("txn_manifest_fd_root", SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        stage = self.tmp / "manifest-fd-stage"
        stage.mkdir(mode=0o700)
        (stage / "approved.txt").write_bytes(b"APPROVED")
        fd = os.open(stage, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            for attempted in (Path(".."), Path("../escape"), Path("/tmp")):
                with self.subTest(path=str(attempted)):
                    with self.assertRaisesRegex(module.InstallError,
                                                "UNSAFE_MANIFEST_WALK_ROOT"):
                        module.contents(attempted, Path("/dev/null"), dir_fd=fd)
            approved = module.contents(Path("."), Path("/dev/null"), dir_fd=fd)
            self.assertEqual(len(approved), 1)
            self.assertTrue(approved[0].startswith("approved.txt|"))
        finally:
            os.close(fd)

    def test_direct_copy_stage_ancestor_swap_never_writes_external(self):
        from unittest import mock
        spec = importlib.util.spec_from_file_location("txn_stage_fd_ancestor", SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        stage_parent = self.tmp / "direct-copy-stage-parent"
        stage_parent.mkdir(mode=0o700)
        stage = stage_parent / "isolated-stage"
        stage.mkdir(mode=0o700)
        detached = self.tmp / "direct-copy-stage-parent-detached"
        external_parent = self.tmp / "direct-copy-external-parent"
        external_parent.mkdir(mode=0o700)
        external_stage = external_parent / stage.name
        external_stage.mkdir(mode=0o700)
        original_open = os.open
        triggered = []
        def redirect_parent_on_stage_open(path, flags, *args, **kwargs):
            name = os.fspath(path)
            if not triggered and (name == str(stage) or
                    (name == stage.name and kwargs.get("dir_fd") is not None)):
                stage_parent.rename(detached)
                stage_parent.symlink_to(external_parent, target_is_directory=True)
                triggered.append(True)
            return original_open(path, flags, *args, **kwargs)
        try:
            with mock.patch("os.open", side_effect=redirect_parent_on_stage_open):
                # This test does not verify sandbox helper identity; never
                # read an environment-selected helper for a stage race.
                module.copy_payload_directory(
                    self.old, stage, Path("/dev/null"))
        finally:
            if stage_parent.is_symlink():
                stage_parent.unlink()
                detached.rename(stage_parent)
        self.assertEqual(triggered, [True], "DIRECT_STAGE_OPEN_HOOK_NOT_EXERCISED")
        self.assertEqual(list(external_stage.iterdir()), [],
                         "DIRECT_STAGE_COPY_ESCAPED_THROUGH_ANCESTOR_SYMLINK")
        self.assertTrue((stage / "chatgpt-cef-v2").is_file())

    def test_source_root_ancestor_swap_never_stages_foreign_bytes(self):
        from unittest import mock
        spec = importlib.util.spec_from_file_location("txn_source_root_swap", SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        source_parent = self.tmp / "approved-source-parent"
        source_parent.mkdir(mode=0o700)
        selected = source_parent / "source"
        selected.mkdir(mode=0o700)
        (selected / "approved.txt").write_bytes(b"APPROVED_SOURCE_ONLY")
        foreign_parent = self.tmp / "foreign-source-parent"
        foreign_parent.mkdir(mode=0o700)
        (foreign_parent / "source").mkdir(mode=0o700)
        foreign = foreign_parent / "source" / "private.txt"
        sentinel = b"FOREIGN_SOURCE_PRIVATE_SENTINEL"
        foreign.write_bytes(sentinel)
        stage = self.tmp / "stage-under-owner-root"
        stage.mkdir(mode=0o700)
        detached = self.tmp / "detached-approved-parent"
        triggered = []
        original_open = os.open
        def swap_at_source_open(path, flags, *args, **kwargs):
            name = os.fspath(path)
            if not triggered and (name == str(selected) or
                    (name == selected.name and kwargs.get("dir_fd") is not None)):
                source_parent.rename(detached)
                source_parent.symlink_to(foreign_parent, target_is_directory=True)
                triggered.append(True)
            return original_open(path, flags, *args, **kwargs)
        try:
            with mock.patch("os.open", side_effect=swap_at_source_open):
                module.copy_payload_directory(selected, stage, Path("/dev/null"))
        finally:
            if source_parent.is_symlink():
                source_parent.unlink()
                detached.rename(source_parent)
        self.assertEqual(triggered, [True], "SOURCE_OPEN_RACE_NOT_EXERCISED")
        self.assertFalse((stage / "private.txt").exists(),
                         "FOREIGN_SOURCE_BYTES_STAGED_AFTER_PARENT_SWAP")
        self.assertTrue((stage / "approved.txt").is_file())
        self.assertEqual(foreign.read_bytes(), sentinel)

    def test_parent_directory_swap_never_stages_external_contents(self):
        from argparse import Namespace
        from unittest import mock
        spec = importlib.util.spec_from_file_location("txn_parent_stage", SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        nested = self.new / "nested"
        nested.mkdir()
        (nested / "legitimate.txt").write_bytes(b"approved-private-fixture")
        outside = self.tmp / "external-folder"
        outside.mkdir()
        sentinel = b"EXTERNAL_PRIVATE_SENTINEL_NEVER_STAGE"
        (outside / "private.txt").write_bytes(sentinel)
        original_scandir, original_open = os.scandir, os.open
        swapped = False
        def force_swap():
            nonlocal swapped
            if not swapped and list(self.app.glob(".stage-*")):
                parked = self.tmp / "parked-nested"
                nested.rename(parked)
                nested.symlink_to(outside, target_is_directory=True)
                swapped = True
        def race_scandir(path):
            if not isinstance(path, int) and os.fspath(path) == os.fspath(nested):
                force_swap()
            return original_scandir(path)
        def race_open(path, flags, *args, **kwargs):
            if path == "nested" and kwargs.get("dir_fd") is not None:
                force_swap()
            return original_open(path, flags, *args, **kwargs)
        with mock.patch("os.scandir", side_effect=race_scandir), mock.patch(
                "os.open", side_effect=race_open):
            with self.assertRaises((module.InstallError, OSError)):
                module.install(Namespace(source=str(self.new), install_root=str(self.app),
                    trusted_sandbox=str(TRUSTED), version="0.8.1", fault="None"))
        self.assertTrue(swapped, "RACE_HOOK_WAS_NOT_EXERCISED")
        for stage in self.app.glob(".stage-*"):
            leaked = stage / "nested" / "private.txt"
            self.assertFalse(leaked.exists(), "EXTERNAL_PAYLOAD_LEAKED_TO_STAGE")

    def test_late_payload_symlink_never_copies_external_bytes(self):
        from argparse import Namespace
        from unittest import mock
        spec = importlib.util.spec_from_file_location("txn_copy_boundary", SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        payload = self.new / "payload.txt"
        payload.write_bytes(b"ordinary")
        outside = self.tmp / "outside.txt"
        sentinel = b"synthetic-private-fixture"
        outside.write_bytes(sentinel)
        original_open = os.open
        swapped = False
        def intercept(path, flags, *args, **kwargs):
            nonlocal swapped
            # Trigger at the real file-open boundary, not at a removable
            # Path.is_symlink precheck. Both old and fd-anchored copies use it.
            if (not swapped and os.fspath(path) in
                    (os.fspath(payload), "payload.txt") and
                    list(self.app.glob(".stage-*"))):
                swapped = True
                payload.unlink()
                payload.symlink_to(outside)
            return original_open(path, flags, *args, **kwargs)
        with mock.patch("os.open", side_effect=intercept):
            with self.assertRaises((module.InstallError, OSError)):
                module.install(Namespace(source=str(self.new), install_root=str(self.app),
                    trusted_sandbox=str(TRUSTED), version="0.8.1", fault="None"))
        self.assertTrue(swapped)
        for stage in self.app.glob(".stage-*"):
            staged = stage / "payload.txt"
            if staged.is_file() and not staged.is_symlink():
                self.assertNotEqual(staged.read_bytes(), sentinel)
        self.assertEqual(outside.read_bytes(), sentinel)
        self.assertFalse(os.path.lexists(self.app / "current"))

    def test_concurrent_install_lock_rejected(self):
        import fcntl
        self.app.mkdir()
        with (self.app / ".swap.lock").open("a+b") as handle:
            (self.app / ".swap.lock").chmod(0o600)
            fcntl.flock(handle,fcntl.LOCK_EX|fcntl.LOCK_NB)
            x=self.invoke()
            self.assertEqual(x.returncode,2)
            self.assertIn("CONCURRENT_INSTALL_LOCKED",x.stderr)
    def test_world_writable_root_rejected(self):
        self.app.mkdir(mode=0o700)
        self.app.chmod(0o777)
        x=self.invoke()
        self.assertEqual(x.returncode,2)
        self.assertIn("UNSAFE_INSTALL_ROOT",x.stderr)
    def test_malicious_lock_symlink_rejected(self):
        self.app.mkdir()
        protected=self.tmp/"unrelated"
        protected.write_text("never change")
        (self.app/".swap.lock").symlink_to(protected)
        bad=self.invoke()
        self.assertEqual(bad.returncode,2)
        self.assertIn("LOCK_SYMLINK_REFUSED",bad.stderr)
        self.assertEqual(protected.read_text(),"never change")
    def test_hardlinked_lock_to_foreign_file_rejected_before_transaction(self):
        self.app.mkdir(mode=0o700)
        external = self.tmp / "unrelated-private-file"
        marker = b"FOREIGN_FILE_MUST_REMAIN_UNCHANGED"
        external.write_bytes(marker)
        external.chmod(0o600)
        os.link(external, self.app / ".swap.lock")
        self.assertEqual(external.stat().st_nlink, 2)
        denied = self.invoke()
        self.assertEqual(denied.returncode, 2, denied.stderr)
        self.assertIn("UNSAFE_INSTALL_LOCK", denied.stderr)
        self.assertEqual(external.read_bytes(), marker)
        self.assertEqual(external.stat().st_nlink, 2)
        self.assertFalse(os.path.lexists(self.app / "current"))
        self.assertFalse(list(self.app.glob(".stage-*")))

    def test_postlock_hardlink_race_rejected_before_staging(self):
        from argparse import Namespace
        from unittest import mock
        spec = importlib.util.spec_from_file_location("txn_lock_hardlink_race", SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        original = module.open_pinned_install_root
        outside = self.tmp / "outside-postlock-hardlink"
        reached = []
        def alias_after_initial_lock(root, lock_fd):
            if not reached:
                os.link(root / ".swap.lock", outside)
                reached.append(True)
            return original(root, lock_fd)
        with mock.patch.object(module, "open_pinned_install_root",
                               side_effect=alias_after_initial_lock):
            with self.assertRaisesRegex(module.InstallError,
                                        "LOCKED_INSTALL_ROOT_REPLACED"):
                module.install(Namespace(source=str(self.old),
                    install_root=str(self.app), trusted_sandbox=str(TRUSTED),
                    version="0.8.1", fault="None", qa_canary=False))
        self.assertEqual(reached, [True])
        self.assertTrue(outside.is_file())
        self.assertFalse(os.path.lexists(self.app / "current"))
        self.assertFalse(list(self.app.glob(".stage-*")))

    def test_missing_root_parent_swap_never_creates_external_directory(self):
        from argparse import Namespace
        from unittest import mock
        spec = importlib.util.spec_from_file_location("txn_create_root_race", SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        parent = self.tmp / "target-parent"
        parent.mkdir(mode=0o700)
        target = parent / "app"
        detached = self.tmp / "detached-target-parent"
        original_mkdir = os.mkdir
        swapped = []
        with tempfile.TemporaryDirectory(prefix="rc-scope-external-") as outside:
            external = Path(outside) / "foreign"
            external.mkdir(mode=0o700)
            def intercept_mkdir(path, mode=0o777, *args, **kwargs):
                name = os.fspath(path)
                if not swapped and (name == str(target) or
                        (name == target.name and kwargs.get("dir_fd") is not None)):
                    parent.rename(detached)
                    parent.symlink_to(external, target_is_directory=True)
                    try:
                        return original_mkdir(path, mode, *args, **kwargs)
                    finally:
                        parent.unlink()
                        detached.rename(parent)
                        swapped.append(True)
                return original_mkdir(path, mode, *args, **kwargs)
            with mock.patch("os.mkdir", side_effect=intercept_mkdir):
                try:
                    module.install(Namespace(source=str(self.old), install_root=str(target),
                        trusted_sandbox=str(TRUSTED), version="0.8.1",
                        fault="None", qa_canary=False))
                except (module.InstallError, OSError):
                    pass
            self.assertEqual(swapped, [True], "CREATION_SWAP_HOOK_NOT_EXERCISED")
            self.assertFalse((external / "app").exists(),
                             "ROOT_MKDIR_ESCAPED_THROUGH_ANCESTOR_SYMLINK")

    def test_existing_root_parent_swap_never_creates_external_lock(self):
        from argparse import Namespace
        from unittest import mock
        spec = importlib.util.spec_from_file_location("txn_open_root_race", SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        parent = self.tmp / "target-parent"
        parent.mkdir(mode=0o700)
        target = parent / "app"
        target.mkdir(mode=0o700)
        detached = self.tmp / "detached-target-parent"
        original_open = os.open
        swapped = []
        with tempfile.TemporaryDirectory(prefix="rc-scope-external-") as outside:
            external = Path(outside) / "foreign"
            external.mkdir(mode=0o700)
            (external / "app").mkdir(mode=0o700)
            def intercept_open(path, flags, *args, **kwargs):
                name = os.fspath(path)
                if not swapped and (name == str(target) or
                        (name == target.name and kwargs.get("dir_fd") is not None)):
                    parent.rename(detached)
                    parent.symlink_to(external, target_is_directory=True)
                    swapped.append(True)
                return original_open(path, flags, *args, **kwargs)
            try:
                with mock.patch("os.open", side_effect=intercept_open):
                    with self.assertRaises((module.InstallError, OSError)):
                        module.install(Namespace(source=str(self.old),
                            install_root=str(target), trusted_sandbox=str(TRUSTED),
                            version="0.8.1", fault="None", qa_canary=False))
            finally:
                if parent.is_symlink():
                    parent.unlink()
                    detached.rename(parent)
            self.assertEqual(swapped, [True], "OPEN_SWAP_HOOK_NOT_EXERCISED")
            self.assertFalse((external / "app" / ".swap.lock").exists(),
                             "INSTALL_LOCK_ESCAPED_THROUGH_ANCESTOR_SYMLINK")

    def test_live_pointer_never_removed_prior_to_atomic_promotion(self):
        source=SCRIPT.read_text()
        self.assertIn("locked_symlink(root, lock.fileno(), previous, rollback.name)", source)
        self.assertIn("locked_replace(root, lock.fileno(), rollback.name, current.name)", source)
        self.assertNotIn("current.replace(rollback)", source)
        self.good(self.invoke(version="0.8.1"))
        old=self.target()
        r=self.invoke(source=self.new,version="0.8.2",fault="AfterBaselineMove")
        self.assertEqual(r.returncode,2)
        self.assertEqual(self.target(),old)
    def test_interrupted_swap_recovery_with_unique_pending_marker(self):
        self.good(self.invoke(version="0.8.1"))
        old=self.target()
        (self.app/"current.pending-qa1").symlink_to(old)
        (self.app/"current").replace(self.app/"current.rollback-qa1")
        self.assertFalse((self.app/"current").exists())
        result=self.good(self.invoke(source=self.new,version="0.8.6"))
        self.assertEqual(result["previous"], old)
        self.assertNotEqual(self.target(),old)
        self.assertFalse((self.app/"current.rollback-qa1").exists())
        self.assertTrue((self.app/old).is_dir())
    def test_interrupted_swap_ambiguous_markers_fail_closed(self):
        self.good(self.invoke(version="0.8.1"))
        old=self.target()
        (self.app/"current.pending-one").symlink_to(old)
        (self.app/"current.pending-two").symlink_to(old)
        (self.app/"current").replace(self.app/"current.rollback-one")
        result=self.invoke(source=self.new,version="0.8.6")
        self.assertEqual(result.returncode,2)
        self.assertIn("INTERRUPTED_SWAP_AMBIGUOUS",result.stderr)
        self.assertFalse(os.path.lexists(self.app/"current"))
        self.assertEqual(os.readlink(self.app/"current.rollback-one"),old)
    def test_interrupted_swap_untrusted_rollback_rejected(self):
        self.good(self.invoke(version="0.8.1"))
        old=self.target()
        (self.app/"current.pending-qa2").symlink_to(old)
        (self.app/"current").replace(self.app/"current.rollback-qa2")
        (self.app/"current.rollback-qa2").unlink()
        (self.app/"current.rollback-qa2").symlink_to("../../../../etc")
        bad=self.invoke(source=self.new,version="0.8.6")
        self.assertEqual(bad.returncode,2)
        self.assertIn("INTERRUPTED_SWAP_INVALID_TARGET",bad.stderr)
        self.assertFalse(os.path.lexists(self.app/"current"))
    def test_interrupted_first_install_no_baseline_refused(self):
        self.app.mkdir()
        (self.app/"current.pending-first").symlink_to("v0.8.1-missing")
        bad=self.invoke(version="0.8.1")
        self.assertEqual(bad.returncode,2)
        self.assertIn("INTERRUPTED_SWAP_NO_RECOVERABLE_BASELINE",bad.stderr)
        self.assertFalse(os.path.lexists(self.app/"current"))
    def test_persist_data_and_directory_entries_on_install(self):
        from unittest import mock
        import stat
        spec=importlib.util.spec_from_file_location("linux_transactional_install", SCRIPT)
        module=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        calls=[]
        original=os.fsync
        def track(fd):
            calls.append(stat.S_ISDIR(os.fstat(fd).st_mode))
            return original(fd)
        from argparse import Namespace
        with mock.patch("os.fsync", side_effect=track):
            result=module.install(Namespace(source=str(self.old),install_root=str(self.app),
                        trusted_sandbox=str(TRUSTED),version="0.8.1",fault="None"))
        self.assertEqual(result["status"],"PASS")
        self.assertIn(True,calls,"No directory fsync on promotion")
        self.assertIn(False,calls,"No regular file fsync in staged payload")
    def test_promote_directory_fsync_failure_restores_old_pointer(self):
        from unittest import mock
        from argparse import Namespace
        self.good(self.invoke(version="0.8.1"))
        old=self.target()
        spec=importlib.util.spec_from_file_location("linux_transactional_install",SCRIPT)
        module=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        original=os.fsync
        def fault_when_new_visible(fd):
            if (self.app/"current").is_symlink() and os.readlink(self.app/"current") != old:
                raise OSError(5,"synthetic fsync failure after promotion")
            return original(fd)
        with mock.patch("os.fsync",side_effect=fault_when_new_visible):
            with self.assertRaises(module.InstallError):
                module.install(Namespace(source=str(self.new),install_root=str(self.app),
                    trusted_sandbox=str(TRUSTED),version="0.8.2",fault="None"))
        self.assertEqual(self.target(),old)
    def run_forced_exit_at_atomic_boundary(self, mode):
        """Separate child process exits without cleanup at precise rename boundary."""
        self.good(self.invoke(version="0.8.1"))
        original = self.target()
        child = r'''
import importlib.util
import io
import multiprocessing
from contextlib import redirect_stderr, redirect_stdout
import os
from pathlib import Path
from argparse import Namespace
script=Path(os.environ["RC_QA_SCRIPT"])
spec=importlib.util.spec_from_file_location("qa_installer", script)
module=importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
real_rename=os.rename
def intercepted(source,target,*args,**kwargs):
    if Path(source).name.startswith("current.pending-") and Path(target).name=="current":
        if os.environ["RC_QA_MODE"]=="before":
            os._exit(72)
        result=real_rename(source,target,*args,**kwargs)
        os._exit(73)
    return real_rename(source,target,*args,**kwargs)
os.rename=intercepted
module.install(Namespace(source=os.environ["RC_QA_SOURCE"],
    install_root=os.environ["RC_QA_ROOT"],
    trusted_sandbox=os.environ["RC_QA_HELPER"], version="0.8.2", fault="None"))
raise SystemExit(99)
'''
        env=os.environ.copy()
        env.update(RC_QA_SCRIPT=str(SCRIPT), RC_QA_SOURCE=str(self.new),
            RC_QA_ROOT=str(self.app), RC_QA_HELPER=str(TRUSTED),
            RC_QA_MODE=mode)
        child_result=subprocess.run([sys.executable,"-c",child],
            env=env,capture_output=True,text=True,timeout=18)
        self.assertEqual(child_result.returncode,
            72 if mode=="before" else 73,child_result.stderr)
        alias=list(self.app.glob("current.rollback-*"))
        self.assertEqual(len(alias),1)
        self.assertTrue(alias[0].is_symlink())
        self.assertEqual(os.readlink(alias[0]),original)
        if mode=="before":
            self.assertEqual(self.target(),original)
            self.assertEqual(len(list(self.app.glob("current.pending-*"))),1)
        else:
            self.assertNotEqual(self.target(),original)
            self.assertEqual(len(list(self.app.glob("current.pending-*"))),0)
            alias[0].replace(self.app/"current")
            fd=os.open(self.app,os.O_RDONLY|os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
            self.assertEqual(self.target(),original)

    def test_runtime_failure_rollback_never_exposes_missing_current(self):
        from unittest import mock
        from argparse import Namespace
        self.good(self.invoke(version="0.8.1"))
        original=self.target()
        spec=importlib.util.spec_from_file_location("qa_installer",SCRIPT)
        module=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        observed=[]
        real_rename=os.rename
        def instrument(source,target,*args,**kwargs):
            if Path(source).name.startswith("current.rollback-") and Path(target).name=="current":
                observed.append((self.app/"current").is_symlink())
                observed.append(os.readlink(self.app/"current")!=original)
            return real_rename(source,target,*args,**kwargs)
        with mock.patch("os.rename",side_effect=instrument):
            with self.assertRaises(module.InstallError) as ctx:
                module.install(Namespace(source=str(self.new),install_root=str(self.app),
                    trusted_sandbox=str(TRUSTED),version="0.8.2",fault="AfterCandidateMove"))
        self.assertIn("SWAP_ABORTED_AND_BASELINE_PRESERVED",str(ctx.exception))
        self.assertEqual(observed,[True,True],"rollback replaced an absent or stale pointer")
        self.assertEqual(self.target(),original)

    def test_forced_exit_before_pointer_swap_preserves_baseline(self):
        self.run_forced_exit_at_atomic_boundary("before")

    def test_forced_exit_after_pointer_swap_supports_manual_rollback(self):
        self.run_forced_exit_at_atomic_boundary("after")

    def test_qa_canary_ancestor_symlink_cannot_escape_fixture(self):
        with tempfile.TemporaryDirectory() as outside:
            link=self.tmp/"outside-qa-ancestor"
            link.symlink_to(outside,target_is_directory=True)
            target=link/"escaped-install"
            rejected=self.invoke(root=target,qa_canary=True)
            self.assertEqual(rejected.returncode,2)
            self.assertIn("PUBLIC_QA_CANARY_FORBIDDEN",rejected.stderr)
            self.assertFalse((Path(outside)/"escaped-install").exists())
    def test_fault_injection_ancestor_symlink_cannot_escape_fixture(self):
        with tempfile.TemporaryDirectory() as outside:
            link=self.tmp/"outside-fault-ancestor"
            link.symlink_to(outside,target_is_directory=True)
            target=link/"escaped-install"
            rejected=self.invoke(root=target,fault="AfterBaselineMove")
            self.assertEqual(rejected.returncode,2)
            self.assertIn("PUBLIC_FAULT_INJECTION_FORBIDDEN",rejected.stderr)
            self.assertFalse((Path(outside)/"escaped-install").exists())
    def test_resolved_install_root_cannot_be_inside_payload(self):
        alias=self.tmp/"source-root-alias"
        alias.symlink_to(self.new,target_is_directory=True)
        bad=self.invoke(source=self.new,root=alias/"must-not-create")
        self.assertEqual(bad.returncode,2)
        self.assertIn("INVALID_SOURCE_ROOT",bad.stderr)
        self.assertFalse((self.new/"must-not-create").exists())

    def test_private_qa_canary_success_promotes(self):
        self.good(self.invoke(version="0.8.1"))
        old=self.target()
        result=self.good(self.invoke(source=self.new,version="0.8.2",qa_canary=True))
        self.assertNotEqual(old,self.target())
        self.assertEqual(result["previous"],old)
        self.assertEqual(len(list(self.app.glob(".qa-canary-*"))),0)
    def test_qa_canary_zero_exit_without_selftest_evidence_rolls_back(self):
        self.good(self.invoke(version="0.8.1"))
        baseline=self.target()
        (self.new/"chatgpt-cef-v2").write_text("#!/bin/sh\nexit 0\n")
        (self.new/"chatgpt-cef-v2").chmod(0o700)
        result=self.invoke(source=self.new,version="0.8.2",qa_canary=True)
        self.assertEqual(result.returncode,2,result.stdout)
        self.assertIn("QA_CANARY_MISSING_SELFTEST_MARKER",result.stderr)
        self.assertEqual(self.target(),baseline)

    def test_qa_canary_partial_markers_rejected(self):
        self.good(self.invoke(version="0.8.1"))
        baseline=self.target()
        (self.new/"chatgpt-cef-v2").write_text("#!/bin/sh\nprintf 'CGWA_SELFTEST PASS\\n' >&2\nexit 0\n")
        (self.new/"chatgpt-cef-v2").chmod(0o700)
        result=self.invoke(source=self.new,version="0.8.2",qa_canary=True)
        self.assertEqual(result.returncode,2,result.stdout)
        self.assertIn("QA_CANARY_MISSING_SELFTEST_MARKER",result.stderr)
        self.assertEqual(self.target(),baseline)

    def test_qa_canary_nonzero_exit_auto_rolls_back(self):
        self.good(self.invoke(version="0.8.1"))
        old=self.target()
        (self.new/"chatgpt-cef-v2").write_text("#!/bin/sh\nexit 17\n")
        (self.new/"chatgpt-cef-v2").chmod(0o700)
        bad=self.invoke(source=self.new,version="0.8.2",qa_canary=True)
        self.assertEqual(bad.returncode,2,bad.stderr)
        self.assertIn("QA_CANARY_FAILED_EXIT",bad.stderr)
        self.assertEqual(old,self.target())
        self.assertEqual(len(list(self.app.glob(".qa-canary-*"))),0)
    def test_qa_canary_timeout_auto_rolls_back(self):
        self.good(self.invoke(version="0.8.1"))
        old=self.target()
        (self.new/"chatgpt-cef-v2").write_text("#!/bin/sh\nsleep 10\n")
        (self.new/"chatgpt-cef-v2").chmod(0o700)
        bad=self.invoke(source=self.new,version="0.8.2",qa_canary=True,canary_timeout=1)
        self.assertEqual(bad.returncode,2,bad.stderr)
        self.assertIn("QA_CANARY_TIMEOUT",bad.stderr)
        self.assertEqual(old,self.target())
        self.assertEqual(len(list(self.app.glob(".qa-canary-*"))),0)
    def test_qa_canary_fifo_log_rejected_and_rollback(self):
        from argparse import Namespace
        from unittest import mock
        self.good(self.invoke(version="0.8.1"))
        old = self.target()
        exe = self.new / "chatgpt-cef-v2"
        exe.write_text('#!/bin/sh\n'
                       'mkfifo "$HOME/chrome_debug.log" || exit 91\n'
                       'printf "CGWA_SELFTEST PASS\\nCGWA_LAST_TAB_SELFTEST PASS\\nCGWA_UI_TAB_CLOSE_SELFTEST PASS\\n" >&2\n')
        exe.chmod(0o700)
        spec = importlib.util.spec_from_file_location("txn_log_boundary", SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        real_open = os.open
        observed = []
        def safe_probe(path, flags, *args, **kwargs):
            if not isinstance(path, int) and Path(path).name == "chrome_debug.log":
                observed.append(bool(flags & os.O_NONBLOCK))
                if not observed[-1]:
                    raise AssertionError("BLOCKING_CANARY_LOG_OPEN")
            return real_open(path, flags, *args, **kwargs)
        with mock.patch("os.open", side_effect=safe_probe):
            with self.assertRaisesRegex(module.InstallError, "QA_CANARY_LOG_UNAVAILABLE"):
                module.install(Namespace(source=str(self.new), install_root=str(self.app),
                    trusted_sandbox=str(TRUSTED), version="0.8.2", fault="None",
                    qa_canary=True, qa_canary_timeout=3))
        self.assertEqual(observed, [True])
        self.assertEqual(self.target(), old)
        self.assertFalse(list(self.app.glob(".qa-canary-*")))

    def test_qa_canary_rejects_external_payload_before_staging(self):
        # A valid-looking payload outside the fixture must not be executed.
        with tempfile.TemporaryDirectory(prefix="rc-qa-external-") as outside:
            external = Path(outside) / "source-external"
            shutil.copytree(self.new, external, symlinks=True)
            result = self.invoke(source=external, qa_canary=True)
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn("PRIVATE_QA_SOURCE_SCOPE_REQUIRED", result.stderr)
            self.assertFalse(self.app.exists())

    def test_public_qa_canary_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            bad=self.invoke(root=Path(d)/"external",qa_canary=True)
            self.assertEqual(bad.returncode,2)
            self.assertIn("PUBLIC_QA_CANARY_FORBIDDEN",bad.stderr)
            self.assertFalse((Path(d)/"external"/"current").exists())
    def test_qa_canary_scrubs_environment_and_profiles(self):
        self.good(self.invoke(version="0.8.1"))
        exe=self.new/"chatgpt-cef-v2"
        exe.write_text('#!/bin/sh\n'
                       'test -z "${RC_QA_SENTINEL:-}" || exit 41\n'
                       'test -d "$HOME" || exit 42\n'
                       'test "$HOME" = "$XDG_CONFIG_HOME" && exit 43\n'
                       'case "$HOME" in *"/.qa-canary-"*) printf "CGWA_SELFTEST PASS\\nCGWA_LAST_TAB_SELFTEST PASS\\nCGWA_UI_TAB_CLOSE_SELFTEST PASS\\n" >&2; exit 0;; *) exit 44;; esac\n')
        exe.chmod(0o700)
        old=os.environ.get("RC_QA_SENTINEL")
        os.environ["RC_QA_SENTINEL"]="SHOULD_NOT_PASS"
        try:
            good=self.invoke(source=self.new,version="0.8.2",qa_canary=True)
        finally:
            if old is None: os.environ.pop("RC_QA_SENTINEL",None)
            else: os.environ["RC_QA_SENTINEL"]=old
        self.good(good)
    def test_qa_canary_success_reaps_descendant_process_group(self):
        # A successful launcher can exit after emitting markers while its
        # detached-from-parent (but same-session) subprocess remains alive.
        import signal
        spec = importlib.util.spec_from_file_location("qa_installer", SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        product = self.tmp / "mock-product"
        product.mkdir()
        marker = self.tmp / "descendant.pid"
        launcher = product / "launch.sh"
        launcher.write_text(
            "#!/bin/sh\n"
            "sleep 25 </dev/null >/dev/null 2>&1 &\n"
            f"echo $! > '{marker}'\n"
            'printf "CGWA_SELFTEST PASS\\nCGWA_LAST_TAB_SELFTEST PASS\\nCGWA_UI_TAB_CLOSE_SELFTEST PASS\\n" >&2\n'
            "exit 0\n")
        launcher.chmod(0o700)
        try:
            module.qa_canary_check(self.tmp, product, "survivor-regression", 3)
            pid = int(marker.read_text())
            proc_stat = Path(f"/proc/{pid}/stat")
            if proc_stat.exists():
                state = proc_stat.read_text().split()[2]
                self.assertEqual(state, "Z", "Canary leaked a live descendant")
        finally:
            if marker.exists():
                try:
                    os.kill(int(marker.read_text()), signal.SIGKILL)
                except ProcessLookupError:
                    pass

    def test_launcher_and_no_credential_access(self):
        self.good(self.invoke())
        launcher=self.app/"current"/"launch.sh"
        p=subprocess.run(["/bin/sh",str(launcher)],capture_output=True,text=True,timeout=8)
        self.assertEqual(p.returncode,0,p.stderr)
        self.assertIn("v1",p.stdout)
        self.assertNotIn("auto_update",launcher.read_text())
class TestHashInputBoundary(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location("txn_hash_boundary", SCRIPT)
        self.mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.mod)

    def test_fifo_refused_without_blocking(self):
        with tempfile.TemporaryDirectory() as d:
            fifo = Path(d) / "fifo"
            os.mkfifo(fifo)
            code = ("import runpy,sys,pathlib; "
                    "m=runpy.run_path(sys.argv[1]); "
                    "m['sha256'](pathlib.Path(sys.argv[2]))")
            result = subprocess.run([sys.executable, "-c", code,
                                     str(SCRIPT), str(fifo)],
                                    capture_output=True, text=True, timeout=3)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("PAYLOAD_NOT_REGULAR_FILE", result.stderr)

    def test_hash_rejects_unapproved_symlink(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            original = root / "original"
            original.write_bytes(b"fixture")
            alias = root / "alias"
            alias.symlink_to(original)
            with self.assertRaises(OSError):
                self.mod.sha256(alias)

    def test_hash_regular_file_and_approved_helper_alias(self):
        import hashlib
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            helper = root / "helper"
            helper.write_bytes(b"fixture")
            src = root / "payload"
            src.mkdir()
            (src / "chrome-sandbox").symlink_to(helper)
            digest = hashlib.sha256(b"fixture").hexdigest()
            self.assertEqual(self.mod.sha256(helper), digest)
            self.assertEqual(self.mod.contents(src, helper),
                             ["chrome-sandbox|" + digest])

    def test_hash_rejects_oversized_sparse_file(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "sparse"
            with p.open("wb") as f:
                f.truncate(4_000_000_000)
            with self.assertRaisesRegex(self.mod.InstallError,
                                        "PAYLOAD_FILE_TOO_LARGE"):
                self.mod.sha256(p)

class TestVersionMetadataBoundary(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location("txn_metadata_boundary", SCRIPT)
        self.mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.mod)

    def test_metadata_replacement_by_symlink_rejected(self):
        from unittest import mock
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            root = base / "root"
            target = "v0.8.3-aaaaaaaaaaaa"
            version = root / target
            version.mkdir(parents=True)
            for name in ("chatgpt-cef-v2", "launch.sh"):
                (version / name).write_text("fixture")
            metadata = version / "product-install.json"
            body = json.dumps({"schema": 1, "version": "0.8.3",
                               "manifestSha256": "a" * 64, "automaticUpdate": False})
            metadata.write_text(body)
            outside = base / "outside.json"
            outside.write_text(body)
            self.assertTrue(self.mod.owned_version_directory(root, target))
            real_stat = os.stat
            swapped = False
            def replace_after_stat(path, *args, **kwargs):
                nonlocal swapped
                result = real_stat(path, *args, **kwargs)
                if (not swapped and not isinstance(path, int) and
                    (os.fspath(path) == str(metadata) or
                     (os.fspath(path) == metadata.name and kwargs.get("dir_fd") is not None))):
                    swapped = True
                    metadata.unlink()
                    metadata.symlink_to(outside)
                return result
            with mock.patch("os.stat", side_effect=replace_after_stat):
                self.assertFalse(self.mod.owned_version_directory(root, target))
            self.assertTrue(swapped)

if __name__=="__main__":
    unittest.main(verbosity=2)
