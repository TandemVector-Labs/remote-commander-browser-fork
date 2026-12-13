#!/usr/bin/env python3
"""QA-only fatal diagnostics regression on exact PR #128 source; no trusted SUID fixture."""
import importlib.util
import os
from unittest import mock
from pathlib import Path
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/linux_transactional_install.py"

class FatalDiagnostics(unittest.TestCase):
    def test_success_markers_do_not_override_fatal_diagnostics(self):
        spec = importlib.util.spec_from_file_location("txn_r105", SCRIPT)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        markers = ("CGWA_SELFTEST PASS\nCGWA_LAST_TAB_SELFTEST PASS\n"
                   "CGWA_UI_TAB_CLOSE_SELFTEST PASS\n")
        cases = [
            ("clean", "", "", "", False),
            ("segfault-stderr", "", "Segmentation fault (core dumped)\n", "", True),
            ("aborted-stderr", "", "Aborted (core dumped)\n", "", True),
            ("fatal-stdout", "FATAL child shutdown\n", "", "", True),
            ("fatal-chrome-log", "", "", "SIGSEGV in CEF subprocess\n", True),
        ]
        for key, output, err, log, fatal in cases:
            with self.subTest(case=key), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                dest = root / "binary"
                dest.mkdir()
                script = dest / "launch.sh"
                body = ("#!/bin/sh\n" + "cat >&2 <<'STDERR'\n" +
                    markers + err + "STDERR\n" +
                    "cat <<'STDOUT'\n" + output + "STDOUT\n")
                if log:
                    body += ("cat > \"$PWD/chrome_debug.log\" <<'CHROMELOG'\n" +
                        log + "CHROMELOG\n")
                script.write_text(body + "exit 0\n")
                script.chmod(0o700)
                if fatal:
                    with self.assertRaisesRegex(mod.InstallError, "QA_CANARY_FATAL"):
                        mod.qa_canary_check(root, dest, key, 3)
                else:
                    mod.qa_canary_check(root, dest, key, 3)
                self.assertFalse((root / (".qa-canary-" + key)).exists())

    def test_untrusted_chromium_log_symlink_fails_closed(self):
        spec = importlib.util.spec_from_file_location("txn_r105b", SCRIPT)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            dest = root / "binary"
            dest.mkdir()
            script = dest / "launch.sh"
            script.write_text("#!/bin/sh\n"
                "printf 'CGWA_SELFTEST PASS\\nCGWA_LAST_TAB_SELFTEST PASS\\n"
                "CGWA_UI_TAB_CLOSE_SELFTEST PASS\\n' >&2\n"
                "ln -s /etc/passwd \"$PWD/chrome_debug.log\"\nexit 0\n")
            script.chmod(0o700)
            with self.assertRaises(OSError):
                mod.qa_canary_check(root, dest, "unsafe-log", 3)
            self.assertFalse((root / ".qa-canary-unsafe-log").exists())

    def test_launcher_symlink_rejected_before_execution(self):
        spec = importlib.util.spec_from_file_location("txn_launcher_fd", SCRIPT)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            dest = root / "candidate"
            dest.mkdir()
            outside = root / "external-fixture.sh"
            sentinel = root / "unexpected-execution"
            outside.write_text("#!/bin/sh\n"
                "touch '" + str(sentinel) + "'\n"
                "printf 'CGWA_SELFTEST PASS\\nCGWA_LAST_TAB_SELFTEST PASS\\nCGWA_UI_TAB_CLOSE_SELFTEST PASS\\n' >&2\n")
            outside.chmod(0o700)
            (dest / "launch.sh").symlink_to(outside)
            with self.assertRaises((mod.InstallError, OSError)):
                mod.qa_canary_check(root, dest, "symlink-launcher", 3)
            self.assertFalse(sentinel.exists())
            self.assertFalse((root / ".qa-canary-symlink-launcher").exists())

    def test_oversized_output_is_rejected_before_unbounded_capture(self):
        spec = importlib.util.spec_from_file_location("txn_capture", SCRIPT)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        for channel in ("stdout", "stderr"):
            with self.subTest(channel=channel), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                dest = root / "candidate"
                dest.mkdir()
                script = dest / "launch.sh"
                stream = "" if channel == "stdout" else " >&2"
                script.write_text(
                    "#!/bin/sh\n"
                    "printf 'CGWA_SELFTEST PASS\\nCGWA_LAST_TAB_SELFTEST PASS\\n"
                    "CGWA_UI_TAB_CLOSE_SELFTEST PASS\\n' >&2\n"
                    "head -c 8388609 /dev/zero" + stream + "\nexit 0\n")
                script.chmod(0o700)
                with self.assertRaisesRegex(
                        mod.InstallError, "QA_CANARY_OUTPUT_TOO_LARGE"):
                    mod.qa_canary_check(root, dest, "oversized-" + channel, 5)
                self.assertFalse(
                    (root / (".qa-canary-oversized-" + channel)).exists())

    def test_canary_spawn_profile_cannot_escape_swapped_root(self):
        spec = importlib.util.spec_from_file_location("qa_profile_fd_guard", SCRIPT)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        with tempfile.TemporaryDirectory(prefix="qa-spawn-owned-") as owned, \
                tempfile.TemporaryDirectory(prefix="qa-spawn-outside-") as external:
            case = Path(owned)
            root = case / "app"
            root.mkdir(mode=0o700)
            candidate = root / "candidate"
            candidate.mkdir(mode=0o700)
            launcher = candidate / "launch.sh"
            launcher.write_text(
                "#!/bin/sh\n"
                "printf 'synthetic' > \"$HOME/QA_EXTERNAL_MARKER\"\n"
                "printf 'CGWA_SELFTEST PASS\\nCGWA_LAST_TAB_SELFTEST PASS\\n"
                "CGWA_UI_TAB_CLOSE_SELFTEST PASS\\n' >&2\n"
                "exit 0\n")
            launcher.chmod(0o700)
            outside = Path(external) / "target"
            outside.mkdir(mode=0o700)
            name = ".qa-canary-profile-escape"
            outside_profile = outside / name
            outside_profile.mkdir(mode=0o700)
            sentinel = outside_profile / "do-not-overwrite-sentinel.txt"
            sentinel.write_text("DO_NOT_MODIFY")
            original_open = os.open
            swapped = []
            def intercept(path, flags, *args, **kwargs):
                if path == candidate.name and kwargs.get("dir_fd") is not None and not swapped:
                    root.rename(case / "detached-app")
                    root.symlink_to(outside, target_is_directory=True)
                    swapped.append(True)
                return original_open(path, flags, *args, **kwargs)
            with mock.patch("os.open", side_effect=intercept):
                mod.qa_canary_check(root, candidate, "profile-escape", 3)
            self.assertEqual(swapped, [True])
            self.assertFalse((outside_profile / "QA_EXTERNAL_MARKER").exists(),
                "QA_CANARY_CHILD_WROTE_OUTSIDE_PINNED_ROOT")
            self.assertEqual(sentinel.read_text(), "DO_NOT_MODIFY")
            self.assertFalse((case / "detached-app" / name).exists())

    def test_qa_cleanup_never_deletes_outside_swapped_root(self):
        spec = importlib.util.spec_from_file_location("qa_cleanup_guard", SCRIPT)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        with tempfile.TemporaryDirectory(prefix="qa-root-owned-") as owned, \
                tempfile.TemporaryDirectory(prefix="qa-outside-owned-") as external:
            case = Path(owned)
            root = case / "app"
            root.mkdir(mode=0o700)
            candidate = root / "candidate"
            candidate.mkdir(mode=0o700)
            outside = Path(external) / "target"
            outside.mkdir(mode=0o700)
            swap_id = "qa-root-swap-negative"
            name = ".qa-canary-" + swap_id
            outside_profile = outside / name
            outside_profile.mkdir(mode=0o700)
            sentinel = outside_profile / "synthetic-test-only-sentinel.txt"
            sentinel.write_text("DO_NOT_DELETE_EXTERNAL_FIXTURE")
            original_open = os.open
            swapped = []
            def intercept(path, flags, *args, **kwargs):
                is_candidate = (Path(path) == candidate or
                    (path == candidate.name and kwargs.get("dir_fd") is not None))
                if is_candidate and not swapped:
                    root.rename(case / "detached-app")
                    root.symlink_to(outside, target_is_directory=True)
                    swapped.append(True)
                return original_open(path, flags, *args, **kwargs)
            with mock.patch("os.open", side_effect=intercept):
                with self.assertRaises((OSError, mod.InstallError)):
                    mod.qa_canary_check(root, candidate, swap_id, 1)
            self.assertEqual(swapped, [True])
            self.assertTrue(sentinel.is_file(),
                            "QA_CLEANUP_DELETED_EXTERNAL_SENTINEL")
            self.assertFalse((case / "detached-app" / name).exists(),
                             "QA_CLEANUP_LEFT_ORIGINAL_PROFILE")

if __name__ == "__main__":
    unittest.main(verbosity=2)
