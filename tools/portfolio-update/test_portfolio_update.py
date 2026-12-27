import hashlib
import json
import shutil
import subprocess  # nosec B404: disposable fixture keys only
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import portfolio_update as u


class TestUpdater(unittest.TestCase):
    def test_executable_refuses_checkout_local_tool(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp).resolve() / "git"
            path.write_bytes(b"not an executable")
            with patch.object(u.shutil, "which", return_value=str(path)), self.assertRaises(u.UpdateError):
                u.executable("git", Path(tmp))
        with self.assertRaises(u.UpdateError):
            u.executable("arbitrary")

    def test_versions(self):
        self.assertEqual(u.release_status("v1.2.9", "v1.2.10"), "newer")
        self.assertEqual(u.release_status("1.2.10", "1.2.10-rc.2"), "local_newer")
        self.assertEqual(u.release_status("2026.12.16.1", "2026.12.27.1"), "newer")
        self.assertEqual(u.release_status("1.2.3-rc.2", "1.2.3-rc.10"), "newer")
        self.assertEqual(u.release_status("legacy", "new-tag"), "manual_comparison_required")

    def test_source_only_official_and_exact_revision(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            current, latest = "a"*40, "b"*40
            with patch.object(u, "OFFLINE_ONLY", False), patch.object(u, "git", side_effect=[str(root), next(iter(u.official_origins())), current, latest + "\trefs/heads/main"]):
                result = u.source(root)
                self.assertEqual(result["available"], latest)
                self.assertEqual(result["status"], "different_revision")
            with (patch.object(u, "OFFLINE_ONLY", False),
                  patch.object(u, "git", side_effect=[str(root), "https://example.invalid/other.git"]),
                  self.assertRaises(u.UpdateError)):
                u.source(root)

    def test_offline_boundary(self):
        with patch.object(u, "OFFLINE_ONLY", True), patch.object(u, "git") as git:
            with self.assertRaises(u.UpdateError):
                u.source(".")
            git.assert_not_called()
            with self.assertRaises(u.UpdateError):
                u.release("stable", "v1.0.0")

    def test_preview_refuses_moved_remote(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            origin = next(iter(u.official_origins()))
            a, b, c = "a"*40, "b"*40, "c"*40
            replies = [str(root), origin, a, b+" refs/heads/main", "", a, origin, c+" refs/heads/main"]
            with (patch.object(u, "OFFLINE_ONLY", False),
                  patch.object(u, "git", side_effect=replies), self.assertRaises(u.UpdateError)):
                u.source(root, True)

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL unavailable")
    def test_signed_manifest_rejects_tampering_and_wrong_identity(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            private, public = root/"private.pem", root/"public.pem"
            manifest, signature, package = root/"manifest.json", root/"manifest.sig", root/"demo.zip"
            openssl = u.executable("openssl")
            subprocess.run([openssl, "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(private)], check=True, capture_output=True)  # nosec B603
            subprocess.run([openssl, "pkey", "-in", str(private), "-pubout", "-out", str(public)], check=True, capture_output=True)  # nosec B603
            package.write_bytes(b"sample fixture")
            pin = hashlib.sha256(public.read_bytes()).hexdigest()
            data = {"schema": 1, "project": u.PROJECT, "channel": "stable", "tag": "v1.2.3",
                    "platform": "windows", "architecture": "x64", "name": package.name,
                    "sha256": hashlib.sha256(package.read_bytes()).hexdigest(),
                    "size": package.stat().st_size}
            manifest.write_text(json.dumps(data),encoding="utf-8")
            subprocess.run([openssl, "dgst", "-sha256", "-sign", str(private), "-out", str(signature), str(manifest)], check=True, capture_output=True)  # nosec B603
            args = [package,manifest,signature,public,pin,"stable","v1.2.3","windows","x64"]
            self.assertEqual(u.verify(*args)["status"], "verified")
            with self.assertRaises(u.UpdateError):
                u.verify(*args[:4],"0"*64,*args[5:])
            with self.assertRaises(u.UpdateError):
                u.verify(*args[:6],"v1.2.4",*args[7:])
            package.write_bytes(b"modified data")
            with self.assertRaises(u.UpdateError):
                u.verify(*args)
            package.write_bytes(b"sample fixture")
            manifest.write_text(json.dumps(dict(data,tag="v1.2.4")),encoding="utf-8")
            with self.assertRaises(u.UpdateError):
                u.verify(*args)


if __name__ == "__main__":
    unittest.main()
