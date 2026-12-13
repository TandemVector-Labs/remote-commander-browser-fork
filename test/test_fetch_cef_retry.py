#!/usr/bin/env python3
"""Offline fake-CDN regression for the pinned, fail-closed CEF fetch path."""
from __future__ import annotations

import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile
import threading
import unittest

SOURCE = Path(__file__).resolve().parents[1] / "scripts" / "fetch-cef.sh"
NAME = "cef_binary_154.0.32+g682c378+chromium-154.0.8037.58_linux64_minimal"
VERSION = "CEF Version:      154.0.32+g682c378+chromium-154.0.8037.58\n"


def tiny_cef_archive() -> bytes:
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w:bz2") as archive:
        raw = VERSION.encode("ascii")
        entry = tarfile.TarInfo(NAME + "/README.txt")
        entry.size = len(raw)
        entry.mode = 0o644
        archive.addfile(entry, io.BytesIO(raw))
    return b.getvalue()


class PinnedCefRetryTest(unittest.TestCase):
    def run_fixture(self, *, failures: int, bad_sha: bool = False):
        payload = tiny_cef_archive()
        with tempfile.TemporaryDirectory(prefix="rc-cef-retry-") as base:
            root = Path(base)
            scripts = root / "scripts"
            scripts.mkdir()
            script = scripts / "fetch-cef.sh"
            contents = SOURCE.read_text(encoding="utf-8")
            expected = "0" * 64 if bad_sha else hashlib.sha256(payload).hexdigest()
            # Only these fixed test-fixture literals differ from production.
            contents, n1 = re.subn(
                r"^URL='[^']+'$", "URL='http://127.0.0.1:1/fixture'",
                contents, count=1, flags=re.MULTILINE)
            contents, n2 = re.subn(
                r"^EXPECTED_SHA256='[0-9a-f]{64}'$",
                "EXPECTED_SHA256='" + expected + "'",
                contents, count=1, flags=re.MULTILINE)
            self.assertEqual((n1, n2), (1, 1))
            self.assertIn("--http1.1", contents)
            self.assertIn("--retry-all-errors", contents)
            script.write_text(contents, encoding="utf-8")
            counter = {"requests": 0}

            class Handler(BaseHTTPRequestHandler):
                def do_GET(self):
                    counter["requests"] += 1
                    if counter["requests"] <= failures:
                        self.send_response(503)
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                        return
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)

                def log_message(self, *_):
                    return

            httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
            try:
                script.write_text(
                    contents.replace(
                        "http://127.0.0.1:1/fixture",
                        f"http://127.0.0.1:{httpd.server_port}/fixture"),
                    encoding="utf-8")
                thread = threading.Thread(target=httpd.serve_forever, daemon=True)
                thread.start()
                result = subprocess.run(
                    ["bash", str(script)], text=True, capture_output=True,
                    timeout=25, check=False)
            finally:
                httpd.shutdown()
                httpd.server_close()
                thread.join(timeout=5)

            archive = root / ".deps/downloads" / (NAME + ".tar.bz2")
            extracted = root / ".deps/cef/README.txt"
            if failures <= 3 and not bad_sha:
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertGreaterEqual(counter["requests"], failures + 1)
                self.assertEqual(hashlib.sha256(archive.read_bytes()).hexdigest(),
                                 expected)
                self.assertEqual(extracted.read_text(), VERSION)
            else:
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(archive.exists(),
                                 "Unverified dependency became promoted")
                self.assertFalse(extracted.exists())
            return result, counter["requests"]

    def test_retries_transient_503_and_promotes_only_sha_valid_payload(self):
        self.run_fixture(failures=1)

    def test_checksum_mismatch_cannot_promote(self):
        result, hits = self.run_fixture(failures=0, bad_sha=True)
        self.assertIn("CEF SHA256 verification failed", result.stderr)
        self.assertEqual(hits, 1)

    def test_exhausted_retries_cannot_promote(self):
        result, hits = self.run_fixture(failures=10)
        self.assertGreaterEqual(hits, 4)
        self.assertNotEqual(result.returncode, 0)


if __name__ == "__main__":
    unittest.main()
