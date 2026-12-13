#!/usr/bin/env python3
"""Synthetic Linux sync tests: reject FIFO without hanging or external IO."""
import importlib.util
import multiprocessing
import os
from pathlib import Path
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "linux_transactional_install.py"


def sync_in_child(path, channel):
    spec = importlib.util.spec_from_file_location("sync_fd_under_test", SCRIPT)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    try:
        m.sync_payload(Path(path))
    except Exception as exc:
        channel.send((type(exc).__name__, str(exc)))
    else:
        channel.send(("PASS", ""))
    finally:
        channel.close()


class FdBoundPayloadSyncTests(unittest.TestCase):
    def test_fifo_is_rejected_without_blocking(self):
        with tempfile.TemporaryDirectory(prefix="rc-sync-test-") as temp:
            root = Path(temp) / "stage"
            (root / "sub").mkdir(parents=True)
            (root / "good.txt").write_bytes(b"fixture")
            os.mkfifo(root / "sub" / "late-fifo", mode=0o600)
            reader, writer = multiprocessing.get_context("fork").Pipe(duplex=False)
            worker = multiprocessing.get_context("fork").Process(
                target=sync_in_child, args=(str(root), writer))
            worker.start()
            writer.close()
            worker.join(3)
            if worker.is_alive():
                worker.kill()
                worker.join()
                reader.close()
                self.fail("PAYLOAD_SYNC_BLOCKED_ON_FIFO")
            self.assertTrue(reader.poll(1), "NO_PAYLOAD_SYNC_RESULT")
            kind, code = reader.recv()
            reader.close()
            self.assertEqual(worker.exitcode, 0)
            self.assertEqual((kind, code),
                             ("InstallError", "PAYLOAD_NOT_REGULAR_FILE"))

    def test_incomplete_walk_fails_closed_for_manifest_and_sync(self):
        with tempfile.TemporaryDirectory(prefix="rc-walk-test-") as temp:
            root = Path(temp) / "stage"
            root.mkdir()
            denied = root / "sub"
            denied.mkdir()
            (denied / "record.txt").write_bytes(b"fixture")
            (root / "good.txt").write_bytes(b"fixture")
            spec = importlib.util.spec_from_file_location("walk_error_under_test", SCRIPT)
            m = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(m)
            denied.chmod(0)
            try:
                try:
                    with os.scandir(denied):
                        pass
                except PermissionError:
                    pass
                else:
                    self.skipTest("Filesystem does not enforce directory denial")
                for walk in (lambda: m.contents(root, root / "unused-helper"),
                             lambda: m.sync_payload(root)):
                    with self.subTest(walk=walk):
                        with self.assertRaises(PermissionError):
                            walk()
            finally:
                denied.chmod(0o700)
            self.assertEqual(len(m.contents(root, root / "unused-helper")), 2)
            m.sync_payload(root)

    def test_regular_files_and_intended_symlinks_are_safe(self):
        with tempfile.TemporaryDirectory(prefix="rc-sync-test-") as temp:
            root = Path(temp) / "stage"
            (root / "sub").mkdir(parents=True)
            (root / "sub" / "file").write_bytes(b"file")
            outside = Path(temp) / "outside"
            outside.write_bytes(b"external fixture")
            (root / "trusted-helper-alias").symlink_to(outside)
            spec = importlib.util.spec_from_file_location("sync_fd_under_test", SCRIPT)
            m = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(m)
            m.sync_payload(root)
            self.assertEqual(outside.read_bytes(), b"external fixture")
            self.assertTrue((root / "trusted-helper-alias").is_symlink())


if __name__ == "__main__":
    unittest.main()
