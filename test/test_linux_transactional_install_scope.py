#!/usr/bin/env python3
"""Hermetic path scope tests; no privileged sandbox, install, or GUI."""
import importlib.util
import os
import pwd
from pathlib import Path
from types import SimpleNamespace
import unittest
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "linux_transactional_install.py"
SPEC = importlib.util.spec_from_file_location("browser_linux_txn_scope", SCRIPT)
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


class InstallScopeTest(unittest.TestCase):
    def test_owner_app_namespace_permitted(self):
        approved = Path(pwd.getpwuid(os.getuid()).pw_dir).resolve() / ".local" / "share" / "chatgpt-cef-v2"
        fixture = ROOT / "test" / "linux-swap-fixture-r1"
        for candidate in (approved, approved / "runtime-v0.8.3"):
            MOD.validate_install_namespace(candidate, fixture)

    def test_approved_canonical_target_returned_after_normalization(self):
        owner = Path(pwd.getpwuid(os.getuid()).pw_dir).resolve() / ".local" / "share" / "chatgpt-cef-v2"
        fixture = ROOT / "test" / "linux-swap-fixture-r1"
        self.assertEqual(MOD.validate_install_namespace(owner / "a" / ".." / "runtime", fixture),
                         owner / "runtime")
        target = fixture / "case-123" / "app"
        self.assertEqual(MOD.validate_install_namespace(target, fixture),
                         target.resolve(strict=False))

    def test_private_qa_fixture_permitted_but_not_fixture_itself(self):
        fixture = ROOT / "test" / "linux-swap-fixture-r1"
        MOD.validate_install_namespace(fixture / "case-123" / "app", fixture)
        with self.assertRaisesRegex(MOD.InstallError, "INSTALL_ROOT_OUTSIDE_PRIVATE_SCOPE"):
            MOD.validate_install_namespace(fixture, fixture)

    def test_other_owned_directories_and_prefix_siblings_rejected(self):
        fixture = ROOT / "test" / "linux-swap-fixture-r1"
        home = Path(pwd.getpwuid(os.getuid()).pw_dir).resolve()
        candidates = (home / ".ssh", home / "Documents", home / ".local" / "share" / "other-app",
                      home / ".local" / "share" / "chatgpt-cef-v2evil",
                      fixture.parent / "linux-swap-fixture-r1-escape")
        for candidate in candidates:
            with self.subTest(path=candidate):
                with self.assertRaisesRegex(MOD.InstallError, "INSTALL_ROOT_OUTSIDE_PRIVATE_SCOPE"):
                    MOD.validate_install_namespace(candidate, fixture)

    def test_home_environment_cannot_redirect_install_scope(self):
        from unittest import mock
        fixture = ROOT / "test" / "linux-swap-fixture-r1"
        with mock.patch.dict(os.environ, {"HOME": "/tmp/attacker-chosen-home"}):
            with self.assertRaisesRegex(MOD.InstallError, "INSTALL_ROOT_OUTSIDE_PRIVATE_SCOPE"):
                MOD.validate_install_namespace(
                    Path("/tmp/attacker-chosen-home/.local/share/chatgpt-cef-v2"), fixture)

    @staticmethod
    def _untrusted_args(root, *, fault="None", qa_canary=False):
        # Neither source nor helper exists. A denied root must be rejected
        # before the installer tries to resolve or read either one.
        return SimpleNamespace(
            version="0.8.3", source="/nonexistent/untrusted-payload",
            trusted_sandbox="/nonexistent/untrusted-helper",
            install_root=str(root), fault=fault, qa_canary=qa_canary)

    def test_invalid_owner_write_namespace_fails_before_payload_io(self):
        outside = Path(pwd.getpwuid(os.getuid()).pw_dir).resolve() / ".ssh" / "browser"
        with self.assertRaisesRegex(MOD.InstallError,
                                    "INSTALL_ROOT_OUTSIDE_PRIVATE_SCOPE"):
            MOD.install(self._untrusted_args(outside))

    def test_alias_target_inside_payload_is_refused_before_payload_io(self):
        with tempfile.TemporaryDirectory(prefix="rc-browser-aliased-payload-") as t:
            temp = Path(t)
            payload = temp / "payload"
            payload.mkdir()
            alias = temp / "payload-alias"
            alias.symlink_to(payload, target_is_directory=True)
            target = alias / "must-not-create"
            args = self._untrusted_args(target)
            args.source = str(payload)
            with self.assertRaisesRegex(MOD.InstallError, "INVALID_SOURCE_ROOT"):
                MOD.install(args)
            self.assertFalse((payload / "must-not-create").exists())

    def test_public_fault_refused_before_payload_io(self):
        outside = Path(pwd.getpwuid(os.getuid()).pw_dir).resolve() / "Documents" / "browser"
        with self.assertRaisesRegex(MOD.InstallError,
                                    "PUBLIC_FAULT_INJECTION_FORBIDDEN"):
            MOD.install(self._untrusted_args(outside, fault="AfterCandidateMove"))

    def test_public_canary_refused_before_payload_io(self):
        outside = Path(pwd.getpwuid(os.getuid()).pw_dir).resolve() / "Documents" / "browser"
        with self.assertRaisesRegex(MOD.InstallError,
                                    "PUBLIC_QA_CANARY_FORBIDDEN"):
            MOD.install(self._untrusted_args(outside, qa_canary=True))

    def test_post_validation_symlink_swap_refuses_before_payload_io(self):
        """Inject a deterministic alias swap at the validator-to-write handoff.

        Both the case root and outside sentinel are test-owned disposable paths.
        The installer must refuse before it reads any untrusted payload or
        touches the target of the newly introduced symlink.
        """
        from unittest import mock
        fixture = (ROOT / "test" / "linux-swap-fixture-r1").resolve(strict=False)
        fixture.mkdir(mode=0o700, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="case-race-", dir=fixture) as case:
            with tempfile.TemporaryDirectory(prefix="outside-race-", dir=fixture.parent) as other:
                candidate = Path(case) / "app"
                victim = Path(other)
                sentinel = victim / "unchanged.txt"
                sentinel.write_text("RACE_TEST_SENTINEL", encoding="utf-8")
                original = MOD.validate_install_namespace
                intercepted = []

                def swap_after_validation(requested, qa_fixture):
                    allowed = original(requested, qa_fixture)
                    self.assertEqual(allowed, candidate)
                    self.assertFalse(candidate.exists())
                    candidate.symlink_to(victim, target_is_directory=True)
                    intercepted.append(True)
                    return allowed

                with mock.patch.object(MOD, "validate_install_namespace",
                                       side_effect=swap_after_validation):
                    with self.assertRaisesRegex(
                            MOD.InstallError,
                            "INSTALL_ROOT_REDIRECTED_AFTER_PREFLIGHT"):
                        MOD.install(self._untrusted_args(candidate))
                self.assertEqual(intercepted, [True])
                self.assertEqual(sentinel.read_text(encoding="utf-8"),
                                 "RACE_TEST_SENTINEL")
                self.assertFalse((victim / ".swap.lock").exists())
                self.assertFalse((victim / "current").exists())

    def test_traversal_normalized_before_scope_check(self):
        fixture = ROOT / "test" / "linux-swap-fixture-r1"
        approved = Path(pwd.getpwuid(os.getuid()).pw_dir).resolve() / ".local" / "share" / "chatgpt-cef-v2"
        escaped = (approved / ".." / ".." / ".." / ".ssh").resolve(strict=False)
        with self.assertRaisesRegex(MOD.InstallError, "INSTALL_ROOT_OUTSIDE_PRIVATE_SCOPE"):
            MOD.validate_install_namespace(escaped, fixture)


if __name__ == "__main__":
    unittest.main()
