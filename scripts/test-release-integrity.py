#!/usr/bin/env python3
"""Bounded release-contract regression using harmless non-product fixtures."""
from __future__ import annotations
import hashlib
import importlib.util
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location(
    "release_integrity", ROOT / "scripts" / "verify-release-assets.py"
)
assert SPEC is not None and SPEC.loader is not None
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)
VERSION = "0.8.2-rc.1"

class ReleaseIntegrityTests(unittest.TestCase):
    def assert_r213_denied(self, result, purge=False):
        """Preserve every fixture artifact; no legacy uninstall or profile purge."""
        if purge:
            self.assertEqual(result.returncode, 64, result.stderr)
            self.assertIn("R213_PROFILE_PURGE_FORBIDDEN", result.stderr)
        else:
            self.assertEqual(result.returncode, 3, result.stderr)
            self.assertIn("R213_RETIREMENT_STATUS=DEFER reason=", result.stdout)
            self.assertIn("R213_DELETE_COUNT=0", result.stdout)


    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="browser release integrity ")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.release = self.root / "release"
        self.release.mkdir()
        self.setup = f"Remote-Commander-Browser-Setup-v{VERSION}.exe"
        self.windows = f"remote-commander-browser-v{VERSION}-windows-x86_64.zip"
        self.linux = f"remote-commander-browser-v{VERSION}-linux-x86_64.tar.gz"
        self.pairs = {
            f"SHA256SUMS-setup-v{VERSION}.txt": self.setup,
            f"SHA256SUMS-windows-v{VERSION}.txt": self.windows,
            f"{self.linux}.sha256": self.linux,
        }
        for manifest, asset in self.pairs.items():
            data = b"NONEXECUTABLE_RELEASE_FIXTURE:" + asset.encode("ascii")
            (self.release / asset).write_bytes(data)
            (self.release / manifest).write_text(
                hashlib.sha256(data).hexdigest() + "  " + asset + "\n",
                encoding="ascii",
            )
        self.manifest = self.release / f"{self.linux}.sha256"

    def rejected(self):
        with self.assertRaises(MODULE.IntegrityError):
            MODULE.verify(VERSION, self.release)

    def test_release_version_ascii_grammar_and_length_boundaries(self):
        accepted = (
            "0.8.1", "001.02.3", "0.8.1-rc.1", "1.2.3-a--",
            "1.2.3-a.", "1.2.3-" + "a" * 74,
        )
        rejected = (
            "", "1", "1.2", "1.2.3.4", "v1.2.3", "1..3",
            "1.2.3-", "1.2.3-.rc", "1.2.3--rc",
            "1.2.3-rc_1", "1.2.3-rc/1", "1.2.3-\n",
            "1.2.3-\N{LATIN SMALL LETTER E WITH ACUTE}",
            "1.2.3-" + "a" * 75, "\N{ARABIC-INDIC DIGIT ONE}.2.3",
        )
        for version in accepted:
            with self.subTest(accepted=version):
                self.assertTrue(MODULE.valid_release_version(version))
        for version in rejected:
            with self.subTest(rejected=version):
                self.assertFalse(MODULE.valid_release_version(version))
                with self.assertRaises(MODULE.IntegrityError):
                    MODULE.verify(version, self.release)

    def test_exact_payloads_and_producer_hashes(self):
        self.assertEqual(len(MODULE.verify(VERSION, self.release)), 3)

    def test_tampered_payload_rejected(self):
        (self.release / self.setup).write_bytes(b"TAMPERED")
        self.rejected()

    def test_missing_payload_rejected(self):
        (self.release / self.windows).unlink()
        self.rejected()

    def test_extra_file_rejected(self):
        (self.release / "unexpected.txt").write_bytes(b"EXTRA")
        self.rejected()

    def test_absolute_producer_path_rejected(self):
        text = self.manifest.read_text(encoding="ascii")
        self.manifest.write_text(text.replace("  ", "  /home/runner/work/project/dist/"), encoding="ascii")
        self.rejected()

    def test_parent_path_rejected(self):
        text = self.manifest.read_text(encoding="ascii")
        self.manifest.write_text(text.replace("  ", "  ../"), encoding="ascii")
        self.rejected()

    def test_duplicate_checksum_record_rejected(self):
        text = self.manifest.read_text(encoding="ascii")
        self.manifest.write_text(text + text, encoding="ascii")
        self.rejected()

    def test_wrong_basename_rejected(self):
        text = self.manifest.read_text(encoding="ascii")
        self.manifest.write_text(text.replace(self.linux, "other.tar.gz"), encoding="ascii")
        self.rejected()

    def test_directory_as_payload_rejected(self):
        member = self.release / self.setup
        member.unlink()
        member.mkdir()
        self.rejected()

    def test_invalid_version_rejected(self):
        for value in ("../0.8", "v0.8.0", "0.8.0/../../x", "0.8.0;echo unsafe", ""):
            with self.subTest(value=value), self.assertRaises(MODULE.IntegrityError):
                MODULE.verify(value, self.release)

    def test_maximum_size_adversarial_checksum_record_rejected(self):
        # A near-miss 512-byte ASCII record must fail in bounded time.
        # (64 hex + 2 spaces + 445 hostile name bytes + newline.)
        record = "f" * 64 + "  " + "0" * 445 + "\n"
        self.assertEqual(len(record.encode("ascii")), 512)
        self.manifest.write_text(record, encoding="ascii")
        self.rejected()

    def test_nonhex_checksum_digest_rejected(self):
        record = self.manifest.read_text(encoding="ascii")
        self.manifest.write_text("g" + record[1:], encoding="ascii")
        self.rejected()

    def test_checksum_separator_must_be_two_spaces(self):
        record = self.manifest.read_text(encoding="ascii")
        self.manifest.write_text(record[:64] + " \t" + record[66:], encoding="ascii")
        self.rejected()

    def _isolated_cli_stage(self):
        fake = self.root / "isolated-repository"
        (fake / "scripts").mkdir(parents=True)
        shutil.copyfile(
            ROOT / "scripts" / "verify-release-assets.py",
            fake / "scripts" / "verify-release-assets.py",
        )
        stage = fake / "dist" / "release"
        shutil.copytree(self.release, stage)
        return fake, stage

    def test_cli_returns_nonzero_for_bad_hash(self):
        import sys
        fake, stage = self._isolated_cli_stage()
        (stage / self.setup).write_bytes(b"TAMPERED")
        result = subprocess.run(
            [sys.executable, str(fake / "scripts" / "verify-release-assets.py"),
             VERSION, "dist/release"],
            cwd=fake, capture_output=True, text=True, timeout=15,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("RELEASE_PRODUCER_SHA256_FAIL", result.stderr)
        self.assertIn("Producer checksum mismatch", result.stderr)

    def test_cli_accepts_only_canonical_fixed_stage(self):
        import sys
        fake, _ = self._isolated_cli_stage()
        result = subprocess.run(
            [sys.executable, str(fake / "scripts" / "verify-release-assets.py"),
             VERSION, "dist/release"],
            cwd=fake, capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("RELEASE_PRODUCER_SHA256_PASS", result.stdout)

    def test_cli_rejects_external_valid_stage(self):
        import sys
        result = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "verify-release-assets.py"),
             VERSION, str(self.release)],
            cwd=ROOT, capture_output=True, text=True, timeout=15,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("RELEASE_STAGING_DIRECTORY_DENIED", result.stderr)

    def test_cli_rejects_stage_aliases(self):
        import sys
        fake, stage = self._isolated_cli_stage()
        for candidate in (str(stage), "dist/../dist/release",
                          "../dist/release", "dist/release/../release"):
            with self.subTest(candidate=candidate):
                result = subprocess.run(
                    [sys.executable, str(fake / "scripts" / "verify-release-assets.py"),
                     VERSION, candidate],
                    cwd=fake, capture_output=True, text=True, timeout=15,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("RELEASE_STAGING_DIRECTORY_DENIED", result.stderr)

    def test_cli_accepts_valid_fixed_real_stage_directory(self):
        import sys
        fake = self.root / "redirected-repo"
        (fake / "scripts").mkdir(parents=True)
        shutil.copyfile(
            ROOT / "scripts" / "verify-release-assets.py",
            fake / "scripts" / "verify-release-assets.py",
        )
        outside = self.root / "outside-stage"
        shutil.copytree(self.release, outside / "release")
        (fake / "dist").symlink_to(outside, target_is_directory=True)
        result = subprocess.run(
            [sys.executable, str(fake / "scripts" / "verify-release-assets.py"),
             VERSION, "dist/release"],
            cwd=fake, capture_output=True, text=True, timeout=15,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("RELEASE_STAGING_DIRECTORY_DENIED", result.stderr)

    @unittest.skipUnless(os.name == "nt", "Windows directory junction semantics")
    def test_cli_rejects_windows_junctioned_stage(self):
        import sys
        for name in ("dist", "release"):
            with self.subTest(junction=name):
                checkout = self.root / ("junction checkout " + name)
                (checkout / "scripts").mkdir(parents=True)
                shutil.copyfile(ROOT / "scripts/verify-release-assets.py",
                                checkout / "scripts/verify-release-assets.py")
                external = self.root / ("external junction " + name)
                external.mkdir()
                shutil.copytree(self.release, external / "release")
                if name == "dist":
                    junction = checkout / "dist"
                    target = external
                else:
                    (checkout / "dist").mkdir()
                    junction = checkout / "dist/release"
                    target = external / "release"
                created = subprocess.run(
                    ["cmd.exe", "/D", "/C", "mklink", "/J", str(junction), str(target)],
                    capture_output=True, text=True, timeout=15)
                self.assertEqual(created.returncode, 0, created.stderr)
                self.assertTrue(junction.is_junction())
                # Valid external checksums must not authorize the redirected CLI stage.
                self.assertEqual(len(MODULE.verify(VERSION, external / "release")), 3)
                result = subprocess.run(
                    [sys.executable, str(checkout / "scripts/verify-release-assets.py"),
                     VERSION, "dist/release"],
                    cwd=checkout, capture_output=True, text=True, timeout=15)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn("RELEASE_STAGING_DIRECTORY_DENIED", result.stderr)

    def test_cli_rejects_valid_but_untrusted_root(self):
        import sys
        result = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "verify-release-assets.py"),
             VERSION, str(self.release)],
            capture_output=True, text=True, timeout=15)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("RELEASE_STAGING_DIRECTORY_DENIED", result.stderr)

    def test_cli_rejects_path_traversal_and_noncanonical_aliases(self):
        import sys
        for name in ("dist/../dist/release", "../dist/release",
                     "dist/release/../release", str(self.release)):
            with self.subTest(name=name):
                result = subprocess.run(
                    [sys.executable, str(ROOT / "scripts" / "verify-release-assets.py"),
                     VERSION, name], cwd=ROOT,
                    capture_output=True, text=True, timeout=15)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("RELEASE_STAGING_DIRECTORY_DENIED", result.stderr)

    def test_cli_accepts_valid_fixed_real_stage_directory(self):
        import sys
        fake = self.root / "minimal-repo"
        scripts = fake / "scripts"
        scripts.mkdir(parents=True)
        shutil.copyfile(ROOT / "scripts" / "verify-release-assets.py",
                        scripts / "verify-release-assets.py")
        stage = fake / "dist" / "release"
        shutil.copytree(self.release, stage)
        result = subprocess.run(
            [sys.executable, str(scripts / "verify-release-assets.py"),
             VERSION, "dist/release"],
            cwd=fake, capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("RELEASE_PRODUCER_SHA256_PASS", result.stdout)

    @unittest.skipUnless(os.name == "posix", "native POSIX parent symlink semantics")
    def test_cli_rejects_symlinked_dist_parent_even_with_valid_assets(self):
        import sys
        fake = self.root / "symlinked-repo"
        scripts = fake / "scripts"
        scripts.mkdir(parents=True)
        shutil.copyfile(ROOT / "scripts" / "verify-release-assets.py",
                        scripts / "verify-release-assets.py")
        # self.root/release has valid, correctly hashed payloads.
        # The dist parent points outside fake even though dist/release is
        # not itself a symlink. The CLI must deny before hashing anything.
        (fake / "dist").symlink_to(self.root, target_is_directory=True)
        result = subprocess.run(
            [sys.executable, str(scripts / "verify-release-assets.py"),
             VERSION, "dist/release"],
            cwd=fake, capture_output=True, text=True, timeout=15)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("RELEASE_STAGING_DIRECTORY_DENIED", result.stderr)

    @unittest.skipUnless(os.name == "nt", "Windows directory junction semantics")
    def test_cli_rejects_windows_junctioned_stage(self):
        import sys
        for name in ("dist", "release"):
            with self.subTest(junction=name):
                checkout = self.root / ("junction checkout " + name)
                (checkout / "scripts").mkdir(parents=True)
                shutil.copyfile(ROOT / "scripts/verify-release-assets.py",
                                checkout / "scripts/verify-release-assets.py")
                external = self.root / ("external junction " + name)
                external.mkdir()
                shutil.copytree(self.release, external / "release")
                if name == "dist":
                    junction = checkout / "dist"
                    target = external
                else:
                    (checkout / "dist").mkdir()
                    junction = checkout / "dist/release"
                    target = external / "release"
                created = subprocess.run(
                    ["cmd.exe", "/D", "/C", "mklink", "/J", str(junction), str(target)],
                    capture_output=True, text=True, timeout=15)
                self.assertEqual(created.returncode, 0, created.stderr)
                self.assertTrue(junction.is_junction())
                # Valid external checksums must not authorize the redirected CLI stage.
                self.assertEqual(len(MODULE.verify(VERSION, external / "release")), 3)
                result = subprocess.run(
                    [sys.executable, str(checkout / "scripts/verify-release-assets.py"),
                     VERSION, "dist/release"],
                    cwd=checkout, capture_output=True, text=True, timeout=15)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn("RELEASE_STAGING_DIRECTORY_DENIED", result.stderr)

    @unittest.skipUnless(os.name == "posix", "native POSIX symlink semantics")
    def test_symlink_member_rejected(self):
        member = self.release / self.setup
        outside = self.root / "outside"
        outside.write_bytes(member.read_bytes())
        member.unlink()
        member.symlink_to(outside)
        self.rejected()

    def test_publication_policy_contract(self):
        workflow = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        self.assertIn("python3 scripts/verify-release-assets.py", workflow)
        self.assertLess(
            workflow.index("python3 scripts/verify-release-assets.py"),
            workflow.index(" > SHA256SUMS.txt"),
        )
        self.assertIn("release_flags=(--draft)", workflow)
        self.assertIn("release_flags=(--draft --prerelease)", workflow)
        self.assertIn('RELEASE_ALREADY_EXISTS_RECONCILE', workflow)
        self.assertIn('test "$actual_draft" = true', workflow)
        self.assertIn('RELEASE_DRAFT_STAGED ownerAcceptance=pending', workflow)
        # The tag build may stage signed assets but must never publish Stable.
        publish = workflow.split("\n  publish:\n", 1)[1]
        self.assertNotIn("release_flags=(--latest)", publish)
        self.assertNotIn("release_flags=(--prerelease --latest=false)", publish)
        self.assertNotIn("gh release edit", publish)
        self.assertNotIn("--draft=false", publish)
        self.assertLess(publish.index("gh attestation verify"), publish.index("gh release create"))
        self.assertIn('needs: [windows, linux, release-contract]', workflow)
        stage = workflow.split("Package and stage exact Windows release assets", 1)[1].split(
            "      - uses:", 1
        )[0]
        self.assertNotIn("if($LASTEXITCODE -ne 0)", stage)

    def test_r256_sigstore_provenance_is_fail_closed_before_browser_release(self):
        workflow = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        assert "permissions:\n  contents: read\n" in workflow
        publish = workflow.split("\n  publish:\n", 1)[1]
        for marker in ("if: github.event_name != 'pull_request'",
                       "needs: [windows, linux, release-contract]",
                       "contents: write", "id-token: write",
                       "attestations: write", "artifact-metadata: write",
                       "R256_RELEASE_PREATTEST_INTEGRITY_PASS",
                       "uses: actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6",
                       "subject-path: 'dist/release/*'",
                       "gh attestation verify",
                       "R256_RELEASE_SIGNED_ATTESTATION_PASS subjects=",
                       'test "$verified" -eq 7'):
            self.assertIn(marker, publish)
        self.assertLess(publish.index("R256_RELEASE_PREATTEST_INTEGRITY_PASS"),
                        publish.index("uses: actions/attest@"))
        self.assertLess(publish.index("uses: actions/attest@"),
                        publish.index("gh attestation verify"))
        self.assertLess(publish.index("gh attestation verify"),
                        publish.index("gh release create"))
        self.assertNotIn("continue-on-error: true", publish)

    @unittest.skipUnless(os.name == "posix", "native Linux package execution")
    def test_actual_packager_checksum_is_portable(self):
        fixture = self.root / "project with spaces"
        for directory in ("scripts", "build/bin", ".deps/cef", "assets"):
            (fixture / directory).mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / "scripts" / "package-release.sh", fixture / "scripts" / "package-release.sh")
        # Preserve the real pinned icon and checksum validation in isolated fixtures.
        shutil.copyfile(ROOT / 'assets' / 'remote-commander-browser-logo.png',
                        fixture / 'assets' / 'remote-commander-browser-logo.png')
        shutil.copyfile(ROOT / "scripts/uninstall-local.sh", fixture / "scripts/uninstall-local.sh")
        shutil.copyfile(ROOT / "scripts/install-local.sh", fixture / "scripts/install-local.sh")
        shutil.copyfile(ROOT / "scripts/linux_transactional_install.py", fixture / "scripts/linux_transactional_install.py")
        (fixture / "VERSION").write_text(VERSION + "\n", encoding="ascii")
        (fixture / "build/bin/chatgpt-cef-v2").write_text("#!/bin/sh\nexit 0\n", encoding="ascii")
        (fixture / "build/bin/chatgpt-cef-v2").chmod(0o755)
        for name in ("LICENSE.txt", "CREDITS.html"):
            (fixture / ".deps/cef" / name).write_text("FIXTURE ONLY\n", encoding="ascii")
        for name in ("NOTICE.md", "THIRD_PARTY_NOTICES.md", "RELEASE_NOTES.md"):
            (fixture / name).write_text("FIXTURE ONLY\n", encoding="ascii")
        result = subprocess.run(
            ["bash", str(fixture / "scripts/package-release.sh")],
            cwd=self.root, capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        sums = fixture / "dist" / f"remote-commander-browser-v{VERSION}-linux-x86_64.tar.gz.sha256"
        line = sums.read_text(encoding="ascii").strip()
        self.assertEqual(line.split("  ", 1)[1], f"remote-commander-browser-v{VERSION}-linux-x86_64.tar.gz")
        check = subprocess.run(
            ["sha256sum", "--check", sums.name], cwd=sums.parent,
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(check.returncode, 0, check.stderr)


    @unittest.skipUnless(os.name == "posix", "native POSIX symlink semantics")
    def test_fresh_install_rejects_symlinked_executable_before_mutation(self):
        fixture = self.root / "symlinked executable fresh-install"
        build = fixture / "build" / "bin"
        scripts = fixture / "scripts"
        scripts.mkdir(parents=True)
        build.mkdir(parents=True)
        shutil.copyfile(ROOT / "scripts" / "install-local.sh", scripts / "install-local.sh")
        (fixture / "VERSION").write_text(VERSION + "\n", encoding="ascii")
        (build / "chrome-sandbox").write_text("INERT FIXTURE\n", encoding="ascii")
        external = self.root / "external inert executable"
        external.write_text("#!/bin/sh\nexit 0\n", encoding="ascii")
        external.chmod(0o755)
        (build / "chatgpt-cef-v2").symlink_to(external)
        home = self.root / "symlinked-executable-home"
        home.mkdir()
        result = subprocess.run(
            ["bash", str(scripts / "install-local.sh"), str(external)],
            env={**os.environ, "HOME": str(home)},
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(result.returncode, 20, result.stderr)
        self.assertIn("PACKAGED_INSTALL_PAYLOAD_MISSING", result.stderr)
        self.assertFalse((home / ".local").exists())
        self.assertTrue(external.is_file())

    @unittest.skipUnless(os.name == "posix", "native generated Linux installer and launcher")
    def test_generated_linux_installer_launcher_and_hash_guards(self):
        import sys
        fixture = self.root / "generated installer project"
        home = self.root / "home with spaces"
        tools = self.root / "guarded fixture tools"
        for directory in ("scripts", "build/bin", ".deps/cef", "assets"):
            (fixture / directory).mkdir(parents=True, exist_ok=True)
        home.mkdir()
        tools.mkdir()
        shutil.copyfile(ROOT / "scripts/package-release.sh", fixture / "scripts/package-release.sh")
        # Preserve the real pinned icon and checksum validation in isolated fixtures.
        shutil.copyfile(ROOT / 'assets' / 'remote-commander-browser-logo.png',
                        fixture / 'assets' / 'remote-commander-browser-logo.png')
        shutil.copyfile(ROOT / "scripts/uninstall-local.sh", fixture / "scripts/uninstall-local.sh")
        shutil.copyfile(ROOT / "scripts/install-local.sh", fixture / "scripts/install-local.sh")
        shutil.copyfile(ROOT / "scripts/linux_transactional_install.py", fixture / "scripts/linux_transactional_install.py")
        (fixture / "VERSION").write_text(VERSION + "\n", encoding="ascii")
        payload = "#!/bin/sh\nprintf '<%s>\\n' \"$@\"\n"
        for name in ("chatgpt-cef-v2", "chrome-sandbox"):
            (fixture / "build/bin" / name).write_text(payload, encoding="ascii")
            (fixture / "build/bin" / name).chmod(0o755)
        for name in ("LICENSE.txt", "CREDITS.html"):
            (fixture / ".deps/cef" / name).write_text("FIXTURE ONLY\n", encoding="ascii")
        for name in ("NOTICE.md", "THIRD_PARTY_NOTICES.md", "RELEASE_NOTES.md"):
            (fixture / name).write_text("FIXTURE ONLY\n", encoding="ascii")
        package = subprocess.run(
            ["bash", str(fixture / "scripts/package-release.sh")],
            cwd=self.root, capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(package.returncode, 0, package.stderr)
        # Pure packager/launcher fixture: the stat stub models a protected
        # helper and its ancestors only. No real helper is executed, no
        # privilege is created, and every sudo invocation fails.
        trusted = self.root / "fixture protected helper"
        trusted.write_text(payload, encoding="ascii")
        sudo_stub = "#!/bin/sh\nexit 91\n"
        stat_stub = "\n".join([
            "#!" + sys.executable,
            "import os,pathlib,sys",
            "a=sys.argv[1:]",
            "if len(a)!=4 or a[0]!='-Lc' or a[2]!='--': raise SystemExit(93)",
            "p=pathlib.Path(a[3]).resolve()",
            "helper=pathlib.Path(os.environ['FIXTURE_HELPER']).resolve()",
            "if a[1]=='%u %g %a' and p==helper: print('0 0 4755')",
            "elif a[1]=='%u %a' and p in helper.parents: print('0 777' if os.environ.get('FIXTURE_UNSAFE_PARENT')=='1' else '0 755')",
            "else: raise SystemExit(94)",
            "",
        ])
        for name, content in (("sudo", sudo_stub), ("stat", stat_stub)):
            (tools / name).write_text(content, encoding="utf-8")
            (tools / name).chmod(0o755)
        env = {
            "HOME": str(home), "PATH": str(tools) + ":/usr/bin:/bin",
            "FIXTURE_HELPER": str(trusted), "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
        }
        stage = fixture / "dist" / f"remote-commander-browser-v{VERSION}-linux-x86_64"
        # A fresh-install command must not overwrite an existing shared launcher.
        launcher = home / ".local/bin/chatgpt-cef-v2"
        launcher.parent.mkdir(parents=True)
        launcher.write_text("KEEP EXISTING LAUNCHER", encoding="utf-8")
        refused = subprocess.run(
            ["bash", str(stage / "install.sh"), str(trusted)], cwd=self.root, env=env,
            capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(refused.returncode, 22, refused.stderr)
        self.assertIn("PACKAGED_INSTALL_EXISTING_LAUNCHER_REFUSED", refused.stderr)
        self.assertEqual(launcher.read_text(), "KEEP EXISTING LAUNCHER")
        self.assertFalse((home / ".local/share/chatgpt-cef-v2").exists())
        # Exercise the actual packaged transactional engine without any fake
        # root privilege or SUID change: an untrusted helper must be refused.
        self.assertEqual((stage / "scripts/linux_transactional_install.py").read_bytes(),
                         (ROOT / "scripts/linux_transactional_install.py").read_bytes())
        txn_root = self.root / "transaction root with spaces"
        transaction = subprocess.run(
            ["bash", str(stage / "install-transactional.sh"), str(txn_root),
             str(stage / "runtime/chrome-sandbox")], cwd=self.root, env=env,
            capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(transaction.returncode, 2, transaction.stderr)
        self.assertIn("INSTALL_ROOT_OUTSIDE_PRIVATE_SCOPE", transaction.stderr)
        self.assertFalse(txn_root.exists())
        # The separate preapproved QA namespace reaches the next independent
        # fail-closed gate: the supplied sandbox is still not root-owned SUID.
        # This does not fake UID or bypass the real sandbox integrity check.
        qa_root = stage / "test/linux-swap-fixture-r1/case-release-contract/app"
        transaction = subprocess.run(
            ["bash", str(stage / "install-transactional.sh"), str(qa_root),
             str(stage / "runtime/chrome-sandbox")], cwd=self.root, env=env,
            capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(transaction.returncode, 2, transaction.stderr)
        self.assertIn("SANDBOX_TRUST_ROOT_MISSING", transaction.stderr)
        self.assertFalse(qa_root.exists())
        self.assertEqual(launcher.read_text(), "KEEP EXISTING LAUNCHER")
        launcher.unlink()
        # The real native metadata (not the stub) rejects the unprivileged
        # fixture before creating runtime or launch surfaces.
        native_env = dict(env, PATH="/usr/bin:/bin")
        refused = subprocess.run(
            ["bash", str(stage / "install.sh"), str(trusted)], cwd=self.root,
            env=native_env, capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(refused.returncode, 25, refused.stderr)
        self.assertFalse((home / ".local/share/chatgpt-cef-v2").exists())
        self.assertFalse(launcher.exists())
        # A foreign-writable ancestor must also fail before mutation.
        refused = subprocess.run(
            ["bash", str(stage / "install.sh"), str(trusted)], cwd=self.root,
            env=dict(env, FIXTURE_UNSAFE_PARENT="1"), capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(refused.returncode, 25, refused.stderr)
        self.assertIn("PACKAGED_INSTALL_SANDBOX_ANCESTOR_UNTRUSTED", refused.stderr)
        self.assertFalse((home / ".local/share/chatgpt-cef-v2").exists())
        self.assertEqual((stage / "scripts/install-local.sh").read_bytes(),
                         (ROOT / "scripts/install-local.sh").read_bytes())
        # Foreign user icons must never be replaced, or create a partial runtime.
        icon = home / ".local/share/icons/hicolor/512x512/apps/remote-commander-browser.png"
        icon.parent.mkdir(parents=True)
        icon.write_bytes(b"FOREIGN_ICON_DO_NOT_OVERWRITE")
        refused_icon = subprocess.run(
            ["bash", str(stage / "install.sh"), str(trusted)], cwd=self.root, env=env,
            capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(refused_icon.returncode, 28, refused_icon.stderr)
        self.assertIn("PACKAGED_INSTALL_EXISTING_ICON_REFUSED", refused_icon.stderr)
        self.assertEqual(icon.read_bytes(), b"FOREIGN_ICON_DO_NOT_OVERWRITE")
        self.assertFalse((home / ".local/share/chatgpt-cef-v2").exists())
        self.assertFalse(launcher.exists())
        icon.unlink()
        install = subprocess.run(
            ["bash", str(stage / "install.sh"), str(trusted)], cwd=self.root, env=env,
            capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(install.returncode, 0, install.stderr)
        launcher = home / ".local/bin/chatgpt-cef-v2"
        icon = home / ".local/share/icons/hicolor/512x512/apps/remote-commander-browser.png"
        self.assertEqual(hashlib.sha256(icon.read_bytes()).hexdigest(),
                         "d724415693a4a4da8c20a065db978467ae979714d9b0559ace7dc33035461195")
        desktop = (home / ".local/share/applications/chatgpt-cef-v2.desktop").read_text(encoding="utf8")
        self.assertIn("Icon=remote-commander-browser", desktop)
        self.assertIn('exec "$BIN" "$@"', launcher.read_text(encoding="utf-8"))
        syntax = subprocess.run(
            ["bash", "-n", str(launcher)], env=env, capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(syntax.returncode, 0, syntax.stderr)
        arguments = ["alpha beta", "*.txt", "--literal=$HOME", "فارسی"]
        launch = subprocess.run(
            [str(launcher), *arguments], env=env, capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(launch.returncode, 0, launch.stderr)
        self.assertEqual(launch.stdout, "".join("<" + value + ">\n" for value in arguments))
        runtime = home / ".local/share/chatgpt-cef-v2" / f"runtime-v{VERSION}"
        binary = runtime / "chatgpt-cef-v2"
        original = binary.read_bytes()
        outside = self.root / "external inert executable for launch"
        outside.write_bytes(original)
        outside.chmod(0o755)
        binary.unlink()
        binary.symlink_to(outside)
        denied = subprocess.run(
            [str(launcher)], env=env, capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(denied.returncode, 20, denied.stderr)
        self.assertEqual(denied.stdout, "")
        self.assertEqual(outside.read_bytes(), original)
        binary.unlink()
        binary.write_bytes(original)
        binary.chmod(0o755)
        binary.write_bytes(original + b"# TAMPER\\n")
        rejected = subprocess.run(
            [str(launcher)], env=env, capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(rejected.returncode, 23, rejected.stderr)
        self.assertEqual(rejected.stdout, "")
        binary.write_bytes(original)
        sandbox = runtime / "chrome-sandbox"
        self.assertTrue(sandbox.is_symlink())
        self.assertEqual(sandbox.resolve(), trusted.resolve())
        helper_bytes = trusted.read_bytes()
        trusted.write_bytes(helper_bytes + b"# TAMPER\\n")
        rejected = subprocess.run(
            [str(launcher)], env=env, capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(rejected.returncode, 24, rejected.stderr)
        self.assertEqual(rejected.stdout, "")
        trusted.write_bytes(helper_bytes)

        self.assertEqual((stage / "scripts/uninstall-local.sh").read_bytes(),
                         (ROOT / "scripts/uninstall-local.sh").read_bytes())
        newer = runtime.parent / "runtime-v9.9.9"
        newer.mkdir()
        (newer / "chrome-sandbox").symlink_to(trusted)
        desktop = home / ".local/share/applications/chatgpt-cef-v2.desktop"
        profile = home / ".config/chatgpt-cef-v2"
        profile.mkdir(parents=True)
        (profile / "session").write_text("PRESERVE", encoding="utf-8")
        refused = subprocess.run(
            ["bash", str(stage / "uninstall.sh"), "--purge-profile"], cwd=self.root, env=env,
            capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(refused.returncode, 2, refused.stderr)
        self.assertIn("PACKAGED_UNINSTALL_ARGUMENT_REFUSED", refused.stderr)
        self.assertEqual((profile / "session").read_text(), "PRESERVE")
        # NoRetire: even after a valid launch and verified rollback fixtures,
        # neither old nor new runtime, launcher, desktop or profile is removed.
        removed = subprocess.run(
            ["bash", str(stage / "uninstall.sh")], cwd=self.root, env=env,
            capture_output=True, text=True, timeout=15,
        )
        self.assert_r213_denied(removed)
        self.assertTrue(runtime.is_dir())
        self.assertTrue(launcher.is_file())
        self.assertTrue(desktop.is_file())
        self.assertTrue((newer / "chrome-sandbox").is_symlink())
        self.assertEqual(trusted.read_bytes(), helper_bytes)
        self.assertEqual((profile / "session").read_text(), "PRESERVE")



    @unittest.skipUnless(os.name == "posix", "Linux runtime/symlink semantics")
    def test_uninstall_old_runtime_denies_live_newer_sandbox_symlink(self):
        # A newer stable runtime can depend on a root-owned helper from an
        # older runtime. No sudo, profile or launcher mutation is permissible.
        home = self.root / "uninstall-home"
        base = home / ".local" / "share" / "chatgpt-cef-v2"
        uninstall_version = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
        old = base / f"runtime-v{uninstall_version}"
        newer = base / "runtime-v9.9.9"
        old.mkdir(parents=True)
        newer.mkdir()
        old_sandbox = old / "chrome-sandbox"
        old_sandbox.write_bytes(b"private test sandbox; no SUID\n")
        (newer / "chrome-sandbox").symlink_to(old_sandbox)
        launcher = home / ".local" / "bin" / "chatgpt-cef-v2"
        launcher.parent.mkdir(parents=True)
        launcher.write_text(f'#!/bin/sh\nRUNTIME="{newer}"\n', encoding="utf-8")
        desktop = home / ".local" / "share" / "applications" / "chatgpt-cef-v2.desktop"
        desktop.parent.mkdir(parents=True)
        desktop.write_text("[Desktop Entry]\nName=Browser\n", encoding="utf-8")
        profile = home / ".config" / "chatgpt-cef-v2"
        profile.mkdir(parents=True)
        (profile / "session").write_text("PRESERVE", encoding="utf-8")
        env = {**os.environ, "HOME": str(home)}
        script = ROOT / "scripts" / "uninstall-local.sh"
        proc = subprocess.run(["bash", str(script)], env=env,
                              capture_output=True, text=True, timeout=12)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("UNINSTALL_SANDBOX_REFERENCED_BY_ANOTHER_VERSION", proc.stderr)
        self.assertTrue(old_sandbox.is_file())
        self.assertTrue((newer / "chrome-sandbox").is_symlink())
        self.assertTrue(launcher.is_file())
        self.assertTrue(desktop.is_file())
        self.assertEqual((profile / "session").read_text(), "PRESERVE")
        # Without the cross-version dependency, retirement may proceed, but
        # it must never remove the newer launcher, desktop entry or profile.
        (newer / "chrome-sandbox").unlink()
        retired = subprocess.run(["bash", str(script)], env=env,
                                capture_output=True, text=True, timeout=12)
        self.assertEqual(retired.returncode, 0, retired.stderr)
        self.assertFalse(old.exists())
        self.assertTrue(newer.exists())
        self.assertTrue(launcher.is_file())
        self.assertTrue(desktop.is_file())
        self.assertEqual((profile / "session").read_text(), "PRESERVE")

    @unittest.skipUnless(os.name == "posix", "Linux runtime/symlink semantics")
    def test_uninstall_runtime_symlink_fails_before_any_mutation(self):
        home = self.root / "uninstall-symlink-home"
        base = home / ".local" / "share" / "chatgpt-cef-v2"
        base.mkdir(parents=True)
        outside = self.root / "uninstall-outside-data"
        outside.mkdir()
        (outside / "sentinel").write_text("DO_NOT_TOUCH", encoding="utf-8")
        uninstall_version = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
        (base / f"runtime-v{uninstall_version}").symlink_to(outside, target_is_directory=True)
        env = {**os.environ, "HOME": str(home)}
        p = subprocess.run(["bash", str(ROOT / "scripts" / "uninstall-local.sh")],
                           env=env, capture_output=True, text=True, timeout=12)
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("UNINSTALL_RUNTIME_REPARSE_REFUSED", p.stderr)
        self.assertEqual((outside / "sentinel").read_text(), "DO_NOT_TOUCH")

    @unittest.skipUnless(os.name == "posix", "Linux launcher assignment semantics")
    def test_uninstall_ambiguous_launcher_preserves_newer_active_version(self):
        version = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
        home = self.root / "ambiguous-launcher-home"
        base = home / ".local/share/chatgpt-cef-v2"
        old = base / f"runtime-v{version}"
        newer = base / "runtime-v9.9.9"
        old.mkdir(parents=True)
        newer.mkdir()
        (old / "OLD_SENTINEL").write_text("PRESERVE", encoding="utf-8")
        (newer / "NEW_SENTINEL").write_text("PRESERVE", encoding="utf-8")
        launcher = home / ".local/bin/chatgpt-cef-v2"
        launcher.parent.mkdir(parents=True)
        launcher.write_text(
            "#!/bin/sh\n"
            f'RUNTIME="{old}"\n'
            f'RUNTIME="{newer}"\n'
            'exec "$RUNTIME/chatgpt-cef-v2"\n', encoding="utf-8")
        desktop = home / ".local/share/applications/chatgpt-cef-v2.desktop"
        desktop.parent.mkdir(parents=True)
        desktop.write_text("KEEP_DESKTOP", encoding="utf-8")
        profile = home / ".config/chatgpt-cef-v2"
        profile.mkdir(parents=True)
        (profile / "session").write_text("KEEP_PROFILE", encoding="utf-8")
        result = subprocess.run(
            ["bash", str(ROOT / "scripts/uninstall-local.sh")],
            env={**os.environ, "HOME": str(home)},
            capture_output=True, text=True, timeout=12)
        self.assertEqual(result.returncode, 48, result.stderr)
        self.assertIn("UNINSTALL_LAUNCHER_RUNTIME_AMBIGUOUS", result.stderr)
        self.assertEqual((old / "OLD_SENTINEL").read_text(), "PRESERVE")
        self.assertEqual((newer / "NEW_SENTINEL").read_text(), "PRESERVE")
        self.assertTrue(launcher.is_file())
        self.assertEqual(desktop.read_text(), "KEEP_DESKTOP")
        self.assertEqual((profile / "session").read_text(), "KEEP_PROFILE")

    @unittest.skipUnless(os.name == "posix", "Linux exported launcher shadow semantics")
    def test_uninstall_exported_runtime_shadow_preserves_newer_launcher(self):
        version = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
        for index, separator in enumerate(("\n", "; ")):
            with self.subTest(separator=repr(separator)):
                home = self.root / f"export-shadow-{index}"
                old = home / ".local/share/chatgpt-cef-v2" / f"runtime-v{version}"
                newer = home / ".local/share/chatgpt-cef-v2/runtime-v9.9.9"
                old.mkdir(parents=True)
                newer.mkdir()
                (old / "OLD_SENTINEL").write_text("PRESERVE", encoding="utf-8")
                (newer / "NEW_SENTINEL").write_text("PRESERVE", encoding="utf-8")
                launcher = home / ".local/bin/chatgpt-cef-v2"
                launcher.parent.mkdir(parents=True)
                launcher.write_text(
                    f'#!/bin/sh\nRUNTIME="{old}"{separator}'
                    f'export RUNTIME="{newer}"\n',
                    encoding="utf-8")
                desktop = home / ".local/share/applications/chatgpt-cef-v2.desktop"
                desktop.parent.mkdir(parents=True)
                desktop.write_text("KEEP_DESKTOP", encoding="utf-8")
                profile = home / ".config/chatgpt-cef-v2"
                profile.mkdir(parents=True)
                (profile / "session").write_text("KEEP_PROFILE", encoding="utf-8")
                result = subprocess.run(
                    ["bash", str(ROOT / "scripts/uninstall-local.sh")],
                    env={**os.environ, "HOME": str(home)},
                    capture_output=True, text=True, timeout=12)
                self.assertEqual(result.returncode, 48, result.stderr)
                self.assertIn("UNINSTALL_LAUNCHER_RUNTIME_AMBIGUOUS", result.stderr)
                self.assertEqual((old / "OLD_SENTINEL").read_text(), "PRESERVE")
                self.assertEqual((newer / "NEW_SENTINEL").read_text(), "PRESERVE")
                self.assertTrue(launcher.is_file())
                self.assertEqual(desktop.read_text(), "KEEP_DESKTOP")
                self.assertEqual((profile / "session").read_text(), "KEEP_PROFILE")

    @unittest.skipUnless(os.name == "posix", "Linux launcher identity semantics")
    def test_uninstall_single_old_launcher_removes_only_old_assets(self):
        version = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
        home = self.root / "single-old-launcher-home"
        old = home / ".local/share/chatgpt-cef-v2" / f"runtime-v{version}"
        old.mkdir(parents=True)
        launcher = home / ".local/bin/chatgpt-cef-v2"
        launcher.parent.mkdir(parents=True)
        launcher.write_text(
            f'#!/bin/sh\nRUNTIME="{old}"\n', encoding="utf-8")
        desktop = home / ".local/share/applications/chatgpt-cef-v2.desktop"
        desktop.parent.mkdir(parents=True)
        desktop.write_text("REMOVE_DESKTOP", encoding="utf-8")
        profile = home / ".config/chatgpt-cef-v2"
        profile.mkdir(parents=True)
        (profile / "session").write_text("KEEP_PROFILE", encoding="utf-8")
        result = subprocess.run(
            ["bash", str(ROOT / "scripts/uninstall-local.sh")],
            env={**os.environ, "HOME": str(home)},
            capture_output=True, text=True, timeout=12)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(old.exists())
        self.assertFalse(launcher.exists())
        self.assertFalse(desktop.exists())
        self.assertEqual((profile / "session").read_text(), "KEEP_PROFILE")

    @unittest.skipUnless(os.name == "posix", "Linux ancestor-symlink semantics")
    def test_uninstall_rejects_symlinked_runtime_ancestors(self):
        version = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
        for location in ("approot", "share"):
            with self.subTest(location=location):
                home = self.root / f"host-{location}"
                outside = self.root / f"external-{location}"
                outside.mkdir()
                if location == "approot":
                    (home / ".local" / "share").mkdir(parents=True)
                    (home / ".local" / "share" / "chatgpt-cef-v2").symlink_to(
                        outside, target_is_directory=True)
                    external_runtime = outside / f"runtime-v{version}"
                else:
                    (home / ".local").mkdir(parents=True)
                    (home / ".local" / "share").symlink_to(
                        outside, target_is_directory=True)
                    external_runtime = outside / "chatgpt-cef-v2" / f"runtime-v{version}"
                external_runtime.mkdir(parents=True)
                sentinel = external_runtime / "SYNTHETIC_DO_NOT_DELETE"
                sentinel.write_text("PRESERVE", encoding="utf-8")
                p = subprocess.run(
                    ["bash", str(ROOT / "scripts" / "uninstall-local.sh")],
                    env={**os.environ, "HOME": str(home)},
                    capture_output=True, text=True, timeout=12)
                self.assertNotEqual(p.returncode, 0, p.stdout)
                self.assertIn("UNINSTALL_ANCESTOR_REPARSE_REFUSED", p.stderr)
                self.assertEqual(sentinel.read_text(encoding="utf-8"), "PRESERVE")

    @unittest.skipUnless(os.name == "posix", "Linux config ancestor-symlink semantics")
    def test_uninstall_purge_profile_rejects_config_ancestor_symlink(self):
        home = self.root / "profile-ancestor-home"
        version = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
        runtime = home / ".local" / "share" / "chatgpt-cef-v2" / f"runtime-v{version}"
        runtime.mkdir(parents=True)
        (runtime / "SYNTHETIC_RUNTIME").write_text("PRESERVE", encoding="utf-8")
        launcher = home / ".local" / "bin" / "chatgpt-cef-v2"
        launcher.parent.mkdir(parents=True)
        launcher.write_text(f'#!/bin/sh\nRUNTIME="{runtime}"\n', encoding="utf-8")
        outside = self.root / "external-config-ancestor"
        (outside / "chatgpt-cef-v2").mkdir(parents=True)
        sentinel = outside / "chatgpt-cef-v2" / "SYNTHETIC_PROFILE"
        sentinel.write_text("PRESERVE", encoding="utf-8")
        (home / ".config").symlink_to(outside, target_is_directory=True)
        p = subprocess.run(
            ["bash", str(ROOT / "scripts" / "uninstall-local.sh"), "--purge-profile"],
            env={**os.environ, "HOME": str(home)},
            capture_output=True, text=True, timeout=12)
        self.assertNotEqual(p.returncode, 0, p.stdout)
        self.assertIn("UNINSTALL_ANCESTOR_REPARSE_REFUSED", p.stderr)
        self.assertEqual(sentinel.read_text(encoding="utf-8"), "PRESERVE")
        self.assertTrue(runtime.is_dir())

    def test_release_version_ascii_grammar_and_length_boundaries(self):
        accepted = (
            "0.8.1", "001.02.3", "0.8.1-rc.1", "1.2.3-a--",
            "1.2.3-a.", "1.2.3-" + "a" * 74,
        )
        rejected = (
            "", "1", "1.2", "1.2.3.4", "v1.2.3", "1..3",
            "1.2.3-", "1.2.3-.rc", "1.2.3--rc",
            "1.2.3-rc_1", "1.2.3-rc/1", "1.2.3-\n",
            "1.2.3-\N{LATIN SMALL LETTER E WITH ACUTE}",
            "1.2.3-" + "a" * 75, "\N{ARABIC-INDIC DIGIT ONE}.2.3",
        )
        for version in accepted:
            with self.subTest(accepted=version):
                self.assertTrue(MODULE.valid_release_version(version))
        for version in rejected:
            with self.subTest(rejected=version):
                self.assertFalse(MODULE.valid_release_version(version))
                with self.assertRaises(MODULE.IntegrityError):
                    MODULE.verify(version, self.release)

    @unittest.skipUnless(os.name == "nt", "Windows directory junction semantics")
    def test_cli_rejects_windows_junctioned_stage(self):
        import sys
        for name in ("dist", "release"):
            with self.subTest(junction=name):
                checkout = self.root / ("junction checkout " + name)
                (checkout / "scripts").mkdir(parents=True)
                shutil.copyfile(ROOT / "scripts/verify-release-assets.py",
                                checkout / "scripts/verify-release-assets.py")
                external = self.root / ("external junction " + name)
                external.mkdir()
                shutil.copytree(self.release, external / "release")
                if name == "dist":
                    junction = checkout / "dist"
                    target = external
                else:
                    (checkout / "dist").mkdir()
                    junction = checkout / "dist/release"
                    target = external / "release"
                created = subprocess.run(
                    ["cmd.exe", "/D", "/C", "mklink", "/J", str(junction), str(target)],
                    capture_output=True, text=True, timeout=15)
                self.assertEqual(created.returncode, 0, created.stderr)
                self.assertTrue(junction.is_junction())
                # Valid external checksums must not authorize the redirected CLI stage.
                self.assertEqual(len(MODULE.verify(VERSION, external / "release")), 3)
                result = subprocess.run(
                    [sys.executable, str(checkout / "scripts/verify-release-assets.py"),
                     VERSION, "dist/release"],
                    cwd=checkout, capture_output=True, text=True, timeout=15)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn("RELEASE_STAGING_DIRECTORY_DENIED", result.stderr)

    @unittest.skipUnless(os.name == "posix", "POSIX checkout executable-bit semantics")
    def test_uninstall_script_keeps_executable_mode(self):
        # A direct ./scripts/uninstall-local.sh invocation requires Git mode 100755.
        script = ROOT / "scripts" / "uninstall-local.sh"
        self.assertTrue(script.stat().st_mode & 0o111,
                        "uninstall-local.sh lost its tracked executable mode")

    @unittest.skipUnless(os.name == "posix", "Linux launcher assignment semantics")
    def test_uninstall_ambiguous_launcher_preserves_newer_active_version(self):
        version = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
        home = self.root / "ambiguous-launcher-home"
        base = home / ".local/share/chatgpt-cef-v2"
        old = base / f"runtime-v{version}"
        newer = base / "runtime-v9.9.9"
        old.mkdir(parents=True)
        newer.mkdir()
        (old / "OLD_SENTINEL").write_text("PRESERVE", encoding="utf-8")
        (newer / "NEW_SENTINEL").write_text("PRESERVE", encoding="utf-8")
        launcher = home / ".local/bin/chatgpt-cef-v2"
        launcher.parent.mkdir(parents=True)
        launcher.write_text(
            "#!/bin/sh\n"
            f'RUNTIME="{old}"\n'
            f'RUNTIME="{newer}"\n'
            'exec "$RUNTIME/chatgpt-cef-v2"\n', encoding="utf-8")
        desktop = home / ".local/share/applications/chatgpt-cef-v2.desktop"
        desktop.parent.mkdir(parents=True)
        desktop.write_text("KEEP_DESKTOP", encoding="utf-8")
        profile = home / ".config/chatgpt-cef-v2"
        profile.mkdir(parents=True)
        (profile / "session").write_text("KEEP_PROFILE", encoding="utf-8")
        result = subprocess.run(
            ["bash", str(ROOT / "scripts/uninstall-local.sh")],
            env={**os.environ, "HOME": str(home)},
            capture_output=True, text=True, timeout=12)
        self.assertEqual(result.returncode, 48, result.stderr)
        self.assertIn("UNINSTALL_LAUNCHER_RUNTIME_AMBIGUOUS", result.stderr)
        self.assertEqual((old / "OLD_SENTINEL").read_text(), "PRESERVE")
        self.assertEqual((newer / "NEW_SENTINEL").read_text(), "PRESERVE")
        self.assertTrue(launcher.is_file())
        self.assertEqual(desktop.read_text(), "KEEP_DESKTOP")
        self.assertEqual((profile / "session").read_text(), "KEEP_PROFILE")

    @unittest.skipUnless(os.name == "posix", "Linux exported launcher shadow semantics")
    def test_uninstall_exported_runtime_shadow_preserves_newer_launcher(self):
        version = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
        for index, separator in enumerate(("\n", "; ")):
            with self.subTest(separator=repr(separator)):
                home = self.root / f"export-shadow-{index}"
                old = home / ".local/share/chatgpt-cef-v2" / f"runtime-v{version}"
                newer = home / ".local/share/chatgpt-cef-v2/runtime-v9.9.9"
                old.mkdir(parents=True)
                newer.mkdir()
                (old / "OLD_SENTINEL").write_text("PRESERVE", encoding="utf-8")
                (newer / "NEW_SENTINEL").write_text("PRESERVE", encoding="utf-8")
                launcher = home / ".local/bin/chatgpt-cef-v2"
                launcher.parent.mkdir(parents=True)
                launcher.write_text(
                    f'#!/bin/sh\nRUNTIME="{old}"{separator}'
                    f'export RUNTIME="{newer}"\n',
                    encoding="utf-8")
                desktop = home / ".local/share/applications/chatgpt-cef-v2.desktop"
                desktop.parent.mkdir(parents=True)
                desktop.write_text("KEEP_DESKTOP", encoding="utf-8")
                profile = home / ".config/chatgpt-cef-v2"
                profile.mkdir(parents=True)
                (profile / "session").write_text("KEEP_PROFILE", encoding="utf-8")
                result = subprocess.run(
                    ["bash", str(ROOT / "scripts/uninstall-local.sh")],
                    env={**os.environ, "HOME": str(home)},
                    capture_output=True, text=True, timeout=12)
                self.assertEqual(result.returncode, 48, result.stderr)
                self.assertIn("UNINSTALL_LAUNCHER_RUNTIME_AMBIGUOUS", result.stderr)
                self.assertEqual((old / "OLD_SENTINEL").read_text(), "PRESERVE")
                self.assertEqual((newer / "NEW_SENTINEL").read_text(), "PRESERVE")
                self.assertTrue(launcher.is_file())
                self.assertEqual(desktop.read_text(), "KEEP_DESKTOP")
                self.assertEqual((profile / "session").read_text(), "KEEP_PROFILE")

    @unittest.skipUnless(os.name == "posix", "Linux launcher exec-target identity semantics")
    def test_uninstall_stale_old_assignment_with_newer_exec_preserves_shared_files(self):
        version = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
        for purge in (False, True):
            with self.subTest(purge=purge):
                home = self.root / ("stale-old-assignment-purge" if purge else "stale-old-assignment")
                old = home / ".local/share/chatgpt-cef-v2" / f"runtime-v{version}"
                newer = home / ".local/share/chatgpt-cef-v2/runtime-v9.9.9"
                old.mkdir(parents=True)
                newer.mkdir()
                (old / "KEEP_OLD").write_text("PRESERVE", encoding="utf-8")
                (newer / "KEEP_NEW").write_text("PRESERVE", encoding="utf-8")
                launcher = home / ".local/bin/chatgpt-cef-v2"
                launcher.parent.mkdir(parents=True)
                source = (
                    "#!/bin/sh\n"
                    f'RUNTIME="{old}"\n'
                    f'exec "{newer}/chatgpt-cef-v2" "$@"\n'
                )
                launcher.write_text(source, encoding="utf-8")
                desktop = home / ".local/share/applications/chatgpt-cef-v2.desktop"
                desktop.parent.mkdir(parents=True)
                desktop.write_text("KEEP_DESKTOP", encoding="utf-8")
                profile = home / ".config/chatgpt-cef-v2"
                profile.mkdir(parents=True)
                (profile / "PRIVATE").write_text("PRESERVE", encoding="utf-8")
                cmd = ["bash", str(ROOT / "scripts/uninstall-local.sh")]
                if purge:
                    cmd.append("--purge-profile")
                result = subprocess.run(
                    cmd, env={**os.environ, "HOME": str(home)},
                    capture_output=True, text=True, timeout=12)
                self.assertEqual(result.returncode, 48, result.stderr)
                self.assertIn("UNINSTALL_LAUNCHER_RUNTIME_AMBIGUOUS", result.stderr)
                self.assertEqual(launcher.read_text(encoding="utf-8"), source)
                self.assertEqual(desktop.read_text(encoding="utf-8"), "KEEP_DESKTOP")
                self.assertEqual((old / "KEEP_OLD").read_text(), "PRESERVE")
                self.assertEqual((newer / "KEEP_NEW").read_text(), "PRESERVE")
                self.assertEqual((profile / "PRIVATE").read_text(), "PRESERVE")

    @unittest.skipUnless(os.name == "posix", "Linux HOME symlink/ancestor semantics")
    def test_uninstall_rejects_symlinked_home_or_home_ancestor_before_mutation(self):
        version = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
        for mode in ("linked-home", "linked-parent"):
            for purge in (False, True):
                with self.subTest(mode=mode, purge=purge):
                    root = self.root / f"home-reparse-{mode}-{int(purge)}"
                    real_parent = root / "external-parent"
                    real = real_parent / "real-home"
                    real.mkdir(parents=True)
                    if mode == "linked-home":
                        alias = root / "home-alias"
                        alias.symlink_to(real, target_is_directory=True)
                        home = alias
                    else:
                        alias = root / "parent-alias"
                        alias.symlink_to(real_parent, target_is_directory=True)
                        home = alias / "real-home"
                    runtime = real / ".local/share/chatgpt-cef-v2" / f"runtime-v{version}"
                    runtime.mkdir(parents=True)
                    sentinel = runtime / "DO_NOT_REMOVE"
                    sentinel.write_text("PRESERVE", encoding="utf-8")
                    launcher = real / ".local/bin/chatgpt-cef-v2"
                    launcher.parent.mkdir(parents=True)
                    launcher.write_text(
                        f'#!/bin/sh\nRUNTIME="{home}/.local/share/chatgpt-cef-v2/runtime-v{version}"\n',
                        encoding="utf-8")
                    desktop = real / ".local/share/applications/chatgpt-cef-v2.desktop"
                    desktop.parent.mkdir(parents=True)
                    desktop.write_text("PRESERVE_DESKTOP", encoding="utf-8")
                    profile = real / ".config/chatgpt-cef-v2"
                    profile.mkdir(parents=True)
                    (profile / "PRIVATE").write_text("KEEP", encoding="utf-8")
                    cmd = ["bash", str(ROOT / "scripts/uninstall-local.sh")]
                    if purge:
                        cmd.append("--purge-profile")
                    result = subprocess.run(
                        cmd, env={**os.environ, "HOME": str(home)},
                        capture_output=True, text=True, timeout=12)
                    self.assertEqual(result.returncode, 49, result.stderr)
                    self.assertIn("UNINSTALL_HOME_REPARSE_REFUSED", result.stderr)
                    self.assertEqual(sentinel.read_text(), "PRESERVE")
                    self.assertTrue(launcher.is_file())
                    self.assertEqual(desktop.read_text(), "PRESERVE_DESKTOP")
                    self.assertEqual((profile / "PRIVATE").read_text(), "KEEP")

    @unittest.skipUnless(os.name == "posix", "Linux launcher identity semantics")
    def test_uninstall_single_old_launcher_removes_only_old_assets(self):
        version = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
        home = self.root / "single-old-launcher-home"
        old = home / ".local/share/chatgpt-cef-v2" / f"runtime-v{version}"
        old.mkdir(parents=True)
        launcher = home / ".local/bin/chatgpt-cef-v2"
        launcher.parent.mkdir(parents=True)
        launcher.write_text(
            f'#!/bin/sh\nRUNTIME="{old}"\n', encoding="utf-8")
        desktop = home / ".local/share/applications/chatgpt-cef-v2.desktop"
        desktop.parent.mkdir(parents=True)
        desktop.write_text("REMOVE_DESKTOP", encoding="utf-8")
        profile = home / ".config/chatgpt-cef-v2"
        profile.mkdir(parents=True)
        (profile / "session").write_text("KEEP_PROFILE", encoding="utf-8")
        result = subprocess.run(
            ["bash", str(ROOT / "scripts/uninstall-local.sh")],
            env={**os.environ, "HOME": str(home)},
            capture_output=True, text=True, timeout=12)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(old.exists())
        self.assertFalse(launcher.exists())
        self.assertFalse(desktop.exists())
        self.assertEqual((profile / "session").read_text(), "KEEP_PROFILE")


    @unittest.skipUnless(os.name == "posix", "POSIX checkout executable-bit semantics")
    def test_uninstall_script_keeps_executable_mode(self):
        # A direct ./scripts/uninstall-local.sh invocation requires Git mode 100755.
        script = ROOT / "scripts" / "uninstall-local.sh"
        self.assertTrue(script.stat().st_mode & 0o111,
                        "uninstall-local.sh lost its tracked executable mode")

    @unittest.skipUnless(os.name == "posix", "Linux runtime/symlink semantics")
    def test_uninstall_old_runtime_denies_live_newer_sandbox_symlink(self):
        # A newer stable runtime can depend on a root-owned helper from an
        # older runtime. No sudo, profile or launcher mutation is permissible.
        home = self.root / "uninstall-home"
        base = home / ".local" / "share" / "chatgpt-cef-v2"
        uninstall_version = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
        old = base / f"runtime-v{uninstall_version}"
        newer = base / "runtime-v9.9.9"
        old.mkdir(parents=True)
        newer.mkdir()
        old_sandbox = old / "chrome-sandbox"
        old_sandbox.write_bytes(b"private test sandbox; no SUID\n")
        (newer / "chrome-sandbox").symlink_to(old_sandbox)
        launcher = home / ".local" / "bin" / "chatgpt-cef-v2"
        launcher.parent.mkdir(parents=True)
        launcher.write_text(f'#!/bin/sh\nRUNTIME="{newer}"\n', encoding="utf-8")
        desktop = home / ".local" / "share" / "applications" / "chatgpt-cef-v2.desktop"
        desktop.parent.mkdir(parents=True)
        desktop.write_text("[Desktop Entry]\nName=Browser\n", encoding="utf-8")
        profile = home / ".config" / "chatgpt-cef-v2"
        profile.mkdir(parents=True)
        (profile / "session").write_text("PRESERVE", encoding="utf-8")
        env = {**os.environ, "HOME": str(home)}
        script = ROOT / "scripts" / "uninstall-local.sh"
        proc = subprocess.run(["bash", str(script)], env=env,
                              capture_output=True, text=True, timeout=12)
        self.assert_r213_denied(proc)
        self.assertTrue(old_sandbox.is_file())
        self.assertTrue((newer / "chrome-sandbox").is_symlink())
        self.assertTrue(launcher.is_file())
        self.assertTrue(desktop.is_file())
        self.assertEqual((profile / "session").read_text(), "PRESERVE")
        # Even without a cross-version dependency, current NoRetire policy
        # refuses mutation until independently verified owner admission.
        (newer / "chrome-sandbox").unlink()
        retired = subprocess.run(["bash", str(script)], env=env,
                                capture_output=True, text=True, timeout=12)
        self.assert_r213_denied(retired)
        self.assertTrue(old.is_dir())
        self.assertTrue(newer.exists())
        self.assertTrue(launcher.is_file())
        self.assertTrue(desktop.is_file())
        self.assertEqual((profile / "session").read_text(), "PRESERVE")

    @unittest.skipUnless(os.name == "posix", "Linux runtime/symlink semantics")
    def test_uninstall_runtime_symlink_fails_before_any_mutation(self):
        home = self.root / "uninstall-symlink-home"
        base = home / ".local" / "share" / "chatgpt-cef-v2"
        base.mkdir(parents=True)
        outside = self.root / "uninstall-outside-data"
        outside.mkdir()
        (outside / "sentinel").write_text("DO_NOT_TOUCH", encoding="utf-8")
        uninstall_version = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
        (base / f"runtime-v{uninstall_version}").symlink_to(outside, target_is_directory=True)
        env = {**os.environ, "HOME": str(home)}
        p = subprocess.run(["bash", str(ROOT / "scripts" / "uninstall-local.sh")],
                           env=env, capture_output=True, text=True, timeout=12)
        self.assert_r213_denied(p)
        self.assertTrue((base / f"runtime-v{uninstall_version}").is_symlink())
        self.assertEqual((outside / "sentinel").read_text(), "DO_NOT_TOUCH")

    @unittest.skipUnless(os.name == "posix", "Linux launcher assignment semantics")
    def test_uninstall_ambiguous_launcher_preserves_newer_active_version(self):
        version = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
        home = self.root / "ambiguous-launcher-home"
        base = home / ".local/share/chatgpt-cef-v2"
        old = base / f"runtime-v{version}"
        newer = base / "runtime-v9.9.9"
        old.mkdir(parents=True)
        newer.mkdir()
        (old / "OLD_SENTINEL").write_text("PRESERVE", encoding="utf-8")
        (newer / "NEW_SENTINEL").write_text("PRESERVE", encoding="utf-8")
        launcher = home / ".local/bin/chatgpt-cef-v2"
        launcher.parent.mkdir(parents=True)
        launcher.write_text(
            "#!/bin/sh\n"
            f'RUNTIME="{old}"\n'
            f'RUNTIME="{newer}"\n'
            'exec "$RUNTIME/chatgpt-cef-v2"\n', encoding="utf-8")
        desktop = home / ".local/share/applications/chatgpt-cef-v2.desktop"
        desktop.parent.mkdir(parents=True)
        desktop.write_text("KEEP_DESKTOP", encoding="utf-8")
        profile = home / ".config/chatgpt-cef-v2"
        profile.mkdir(parents=True)
        (profile / "session").write_text("KEEP_PROFILE", encoding="utf-8")
        result = subprocess.run(
            ["bash", str(ROOT / "scripts/uninstall-local.sh")],
            env={**os.environ, "HOME": str(home)},
            capture_output=True, text=True, timeout=12)
        self.assert_r213_denied(result)
        self.assertEqual((old / "OLD_SENTINEL").read_text(), "PRESERVE")
        self.assertEqual((newer / "NEW_SENTINEL").read_text(), "PRESERVE")
        self.assertTrue(launcher.is_file())
        self.assertEqual(desktop.read_text(), "KEEP_DESKTOP")
        self.assertEqual((profile / "session").read_text(), "KEEP_PROFILE")

    @unittest.skipUnless(os.name == "posix", "Linux exported launcher shadow semantics")
    def test_uninstall_exported_runtime_shadow_preserves_newer_launcher(self):
        version = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
        for index, separator in enumerate(("\n", "; ")):
            with self.subTest(separator=repr(separator)):
                home = self.root / f"export-shadow-{index}"
                old = home / ".local/share/chatgpt-cef-v2" / f"runtime-v{version}"
                newer = home / ".local/share/chatgpt-cef-v2/runtime-v9.9.9"
                old.mkdir(parents=True)
                newer.mkdir()
                (old / "OLD_SENTINEL").write_text("PRESERVE", encoding="utf-8")
                (newer / "NEW_SENTINEL").write_text("PRESERVE", encoding="utf-8")
                launcher = home / ".local/bin/chatgpt-cef-v2"
                launcher.parent.mkdir(parents=True)
                launcher.write_text(
                    f'#!/bin/sh\nRUNTIME="{old}"{separator}'
                    f'export RUNTIME="{newer}"\n',
                    encoding="utf-8")
                desktop = home / ".local/share/applications/chatgpt-cef-v2.desktop"
                desktop.parent.mkdir(parents=True)
                desktop.write_text("KEEP_DESKTOP", encoding="utf-8")
                profile = home / ".config/chatgpt-cef-v2"
                profile.mkdir(parents=True)
                (profile / "session").write_text("KEEP_PROFILE", encoding="utf-8")
                result = subprocess.run(
                    ["bash", str(ROOT / "scripts/uninstall-local.sh")],
                    env={**os.environ, "HOME": str(home)},
                    capture_output=True, text=True, timeout=12)
                self.assert_r213_denied(result)
                self.assertEqual((old / "OLD_SENTINEL").read_text(), "PRESERVE")
                self.assertEqual((newer / "NEW_SENTINEL").read_text(), "PRESERVE")
                self.assertTrue(launcher.is_file())
                self.assertEqual(desktop.read_text(), "KEEP_DESKTOP")
                self.assertEqual((profile / "session").read_text(), "KEEP_PROFILE")

    @unittest.skipUnless(os.name == "posix", "Linux launcher exec-target identity semantics")
    def test_uninstall_stale_old_assignment_with_newer_exec_preserves_shared_files(self):
        version = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
        for purge in (False, True):
            with self.subTest(purge=purge):
                home = self.root / ("stale-old-assignment-purge" if purge else "stale-old-assignment")
                old = home / ".local/share/chatgpt-cef-v2" / f"runtime-v{version}"
                newer = home / ".local/share/chatgpt-cef-v2/runtime-v9.9.9"
                old.mkdir(parents=True)
                newer.mkdir()
                (old / "KEEP_OLD").write_text("PRESERVE", encoding="utf-8")
                (newer / "KEEP_NEW").write_text("PRESERVE", encoding="utf-8")
                launcher = home / ".local/bin/chatgpt-cef-v2"
                launcher.parent.mkdir(parents=True)
                source = (
                    "#!/bin/sh\n"
                    f'RUNTIME="{old}"\n'
                    f'exec "{newer}/chatgpt-cef-v2" "$@"\n'
                )
                launcher.write_text(source, encoding="utf-8")
                desktop = home / ".local/share/applications/chatgpt-cef-v2.desktop"
                desktop.parent.mkdir(parents=True)
                desktop.write_text("KEEP_DESKTOP", encoding="utf-8")
                profile = home / ".config/chatgpt-cef-v2"
                profile.mkdir(parents=True)
                (profile / "PRIVATE").write_text("PRESERVE", encoding="utf-8")
                cmd = ["bash", str(ROOT / "scripts/uninstall-local.sh")]
                if purge:
                    cmd.append("--purge-profile")
                result = subprocess.run(
                    cmd, env={**os.environ, "HOME": str(home)},
                    capture_output=True, text=True, timeout=12)
                self.assert_r213_denied(result, purge=purge)
                self.assertEqual(launcher.read_text(encoding="utf-8"), source)
                self.assertEqual(desktop.read_text(encoding="utf-8"), "KEEP_DESKTOP")
                self.assertEqual((old / "KEEP_OLD").read_text(), "PRESERVE")
                self.assertEqual((newer / "KEEP_NEW").read_text(), "PRESERVE")
                self.assertEqual((profile / "PRIVATE").read_text(), "PRESERVE")

    @unittest.skipUnless(os.name == "posix", "Linux HOME symlink/ancestor semantics")
    def test_uninstall_rejects_symlinked_home_or_home_ancestor_before_mutation(self):
        version = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
        for mode in ("linked-home", "linked-parent"):
            for purge in (False, True):
                with self.subTest(mode=mode, purge=purge):
                    root = self.root / f"home-reparse-{mode}-{int(purge)}"
                    real_parent = root / "external-parent"
                    real = real_parent / "real-home"
                    real.mkdir(parents=True)
                    if mode == "linked-home":
                        alias = root / "home-alias"
                        alias.symlink_to(real, target_is_directory=True)
                        home = alias
                    else:
                        alias = root / "parent-alias"
                        alias.symlink_to(real_parent, target_is_directory=True)
                        home = alias / "real-home"
                    runtime = real / ".local/share/chatgpt-cef-v2" / f"runtime-v{version}"
                    runtime.mkdir(parents=True)
                    sentinel = runtime / "DO_NOT_REMOVE"
                    sentinel.write_text("PRESERVE", encoding="utf-8")
                    launcher = real / ".local/bin/chatgpt-cef-v2"
                    launcher.parent.mkdir(parents=True)
                    launcher.write_text(
                        f'#!/bin/sh\nRUNTIME="{home}/.local/share/chatgpt-cef-v2/runtime-v{version}"\n',
                        encoding="utf-8")
                    desktop = real / ".local/share/applications/chatgpt-cef-v2.desktop"
                    desktop.parent.mkdir(parents=True)
                    desktop.write_text("PRESERVE_DESKTOP", encoding="utf-8")
                    profile = real / ".config/chatgpt-cef-v2"
                    profile.mkdir(parents=True)
                    (profile / "PRIVATE").write_text("KEEP", encoding="utf-8")
                    cmd = ["bash", str(ROOT / "scripts/uninstall-local.sh")]
                    if purge:
                        cmd.append("--purge-profile")
                    result = subprocess.run(
                        cmd, env={**os.environ, "HOME": str(home)},
                        capture_output=True, text=True, timeout=12)
                    self.assert_r213_denied(result, purge=purge)
                    self.assertEqual(sentinel.read_text(), "PRESERVE")
                    self.assertTrue(launcher.is_file())
                    self.assertEqual(desktop.read_text(), "PRESERVE_DESKTOP")
                    self.assertEqual((profile / "PRIVATE").read_text(), "KEEP")

    @unittest.skipUnless(os.name == "posix", "Linux launcher identity semantics")
    def test_uninstall_single_old_launcher_removes_only_old_assets(self):
        version = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
        home = self.root / "single-old-launcher-home"
        old = home / ".local/share/chatgpt-cef-v2" / f"runtime-v{version}"
        old.mkdir(parents=True)
        launcher = home / ".local/bin/chatgpt-cef-v2"
        launcher.parent.mkdir(parents=True)
        launcher.write_text(
            f'#!/bin/sh\nRUNTIME="{old}"\n', encoding="utf-8")
        desktop = home / ".local/share/applications/chatgpt-cef-v2.desktop"
        desktop.parent.mkdir(parents=True)
        desktop.write_text("REMOVE_DESKTOP", encoding="utf-8")
        profile = home / ".config/chatgpt-cef-v2"
        profile.mkdir(parents=True)
        (profile / "session").write_text("KEEP_PROFILE", encoding="utf-8")
        result = subprocess.run(
            ["bash", str(ROOT / "scripts/uninstall-local.sh")],
            env={**os.environ, "HOME": str(home)},
            capture_output=True, text=True, timeout=12)
        # The historical method name predates the accepted NoRetire policy:
        # now even a single apparently inactive runtime is never deleted.
        self.assert_r213_denied(result)
        self.assertTrue(old.is_dir())
        self.assertTrue(launcher.is_file())
        self.assertTrue(desktop.is_file())
        self.assertEqual((profile / "session").read_text(), "KEEP_PROFILE")

    @unittest.skipUnless(os.name == "posix", "Linux ancestor-symlink semantics")
    def test_uninstall_rejects_symlinked_runtime_ancestors(self):
        version = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
        for location in ("approot", "share"):
            with self.subTest(location=location):
                home = self.root / f"host-{location}"
                outside = self.root / f"external-{location}"
                outside.mkdir()
                if location == "approot":
                    (home / ".local" / "share").mkdir(parents=True)
                    (home / ".local" / "share" / "chatgpt-cef-v2").symlink_to(
                        outside, target_is_directory=True)
                    external_runtime = outside / f"runtime-v{version}"
                else:
                    (home / ".local").mkdir(parents=True)
                    (home / ".local" / "share").symlink_to(
                        outside, target_is_directory=True)
                    external_runtime = outside / "chatgpt-cef-v2" / f"runtime-v{version}"
                external_runtime.mkdir(parents=True)
                sentinel = external_runtime / "SYNTHETIC_DO_NOT_DELETE"
                sentinel.write_text("PRESERVE", encoding="utf-8")
                p = subprocess.run(
                    ["bash", str(ROOT / "scripts" / "uninstall-local.sh")],
                    env={**os.environ, "HOME": str(home)},
                    capture_output=True, text=True, timeout=12)
                self.assert_r213_denied(p)
                self.assertEqual(sentinel.read_text(encoding="utf-8"), "PRESERVE")

    @unittest.skipUnless(os.name == "posix", "Linux config ancestor-symlink semantics")
    def test_uninstall_purge_profile_rejects_config_ancestor_symlink(self):
        home = self.root / "profile-ancestor-home"
        version = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
        runtime = home / ".local" / "share" / "chatgpt-cef-v2" / f"runtime-v{version}"
        runtime.mkdir(parents=True)
        (runtime / "SYNTHETIC_RUNTIME").write_text("PRESERVE", encoding="utf-8")
        launcher = home / ".local" / "bin" / "chatgpt-cef-v2"
        launcher.parent.mkdir(parents=True)
        launcher.write_text(f'#!/bin/sh\nRUNTIME="{runtime}"\n', encoding="utf-8")
        outside = self.root / "external-config-ancestor"
        (outside / "chatgpt-cef-v2").mkdir(parents=True)
        sentinel = outside / "chatgpt-cef-v2" / "SYNTHETIC_PROFILE"
        sentinel.write_text("PRESERVE", encoding="utf-8")
        (home / ".config").symlink_to(outside, target_is_directory=True)
        p = subprocess.run(
            ["bash", str(ROOT / "scripts" / "uninstall-local.sh"), "--purge-profile"],
            env={**os.environ, "HOME": str(home)},
            capture_output=True, text=True, timeout=12)
        self.assert_r213_denied(p, purge=True)
        self.assertEqual(sentinel.read_text(encoding="utf-8"), "PRESERVE")
        self.assertTrue(runtime.is_dir())

if __name__ == "__main__":
    unittest.main(verbosity=2)
