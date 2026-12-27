"""Portfolio update helper v1: explicit discovery and offline verification; never installs."""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import shutil
import subprocess  # nosec B404: fixed local tools only, with no shell
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path

PROJECT = "test3457890/-Kairos-Triage-Lab"
PUBLIC = True
OFFLINE_ONLY = True
STANDARD_VERSION = "1.0"
SHA = re.compile(r"[0-9a-f]{40}")
DIGEST = re.compile(r"[0-9a-f]{64}")
SAFE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._ -]{0,199}")
VERSION = re.compile(r"v?(\d+(?:\.\d+){1,3})(?:-([0-9A-Za-z.-]+))?", re.ASCII)


class UpdateError(Exception):
    pass


def clean(text, limit=800):
    return "".join(c if c in "\n\t" or (c.isprintable() and c not in "\u202a\u202b\u202d\u202e\u2066\u2067\u2068\u2069") else " " for c in str(text))[:limit]


def executable(name, checkout=None):
    """Resolve an operator-installed tool, never a relative or repo-local executable."""
    if name not in {"git", "openssl"}:
        raise UpdateError("Unsupported maintenance executable.")
    excluded = [Path.cwd().resolve(), Path(__file__).resolve().parent]
    if checkout is not None:
        excluded.append(Path(checkout).resolve())
    directories = []
    for entry in os.environ.get("PATH", "").split(os.pathsep):
        candidate = Path(entry)
        if not entry or not candidate.is_absolute():
            continue
        resolved = candidate.resolve()
        if any(resolved.is_relative_to(root) for root in excluded):
            continue
        directories.append(str(resolved))
    found = shutil.which(name, path=os.pathsep.join(directories)) if directories else None
    if not found:
        raise UpdateError(f"Install {name} in a trusted absolute PATH directory.")
    resolved = Path(found).resolve()
    if not resolved.is_file() or any(resolved.is_relative_to(root) for root in excluded):
        raise UpdateError("Refusing a checkout-local or working-directory executable.")
    return str(resolved)


def git(root, *args):
    # Never inherit repository-selection overrides or Git tracing of credentials.
    env = {k: v for k, v in os.environ.items() if not k.startswith(("GIT_TRACE", "GIT_CONFIG_"))}
    for key in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR", "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES"):
        env.pop(key, None)
    env.update(GIT_TERMINAL_PROMPT="0", GIT_NO_REPLACE_OBJECTS="1")
    try:
        # The caller constructs the Git arguments; origin and revision identifiers are checked above use.
        r = subprocess.run([executable("git", root), "-C", str(root), *args], check=False, env=env, capture_output=True,  # nosec B603
                           text=True, encoding="utf-8", errors="replace", timeout=30)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise UpdateError("Git is unavailable or timed out.") from exc
    if r.returncode:
        raise UpdateError("Git " + args[0] + " failed. Check connectivity, access, and checkout.")
    return r.stdout.strip()


def official_origins():
    return {f"https://github.com/{PROJECT}", f"https://github.com/{PROJECT}.git",
            f"git@github.com:{PROJECT}.git", f"ssh://git@github.com/{PROJECT}.git"}


def source(root, preview=False):
    if OFFLINE_ONLY:
        raise UpdateError("Network discovery is disabled for this offline project.")
    root = Path(root).resolve()
    if Path(git(root, "rev-parse", "--show-toplevel")).resolve() != root:
        raise UpdateError("Choose the original repository checkout, not a subfolder.")
    if git(root, "remote", "get-url", "origin") not in official_origins():
        raise UpdateError("Origin is not the official project repository.")
    current = git(root, "rev-parse", "HEAD")
    result = git(root, "ls-remote", "--exit-code", "origin", "refs/heads/main")
    fields = result.split()
    if not SHA.fullmatch(current) or len(fields) != 2 or not SHA.fullmatch(fields[0]) or fields[1] != "refs/heads/main":
        raise UpdateError("Invalid revision response.")
    latest = fields[0]
    report = {"project": PROJECT, "channel": "development-source", "installed": current,
              "available": latest, "status": "current" if current == latest else "different_revision",
              "installation": "not performed"}
    if preview and current != latest:
        # Fetch objects only, never update the working tree, branch, tags or FETCH_HEAD.
        git(root, "fetch", "--no-tags", "--no-recurse-submodules", "--no-write-fetch-head",
            "--refmap=", "origin", latest)
        if git(root, "rev-parse", "HEAD") != current:
            raise UpdateError("Local HEAD moved during preview; check again.")
        if git(root, "remote", "get-url", "origin") not in official_origins():
            raise UpdateError("Origin changed during preview.")
        if git(root, "ls-remote", "--exit-code", "origin", "refs/heads/main").split() != [latest, "refs/heads/main"]:
            raise UpdateError("GitHub main changed during preview; check again.")
        base = git(root, "merge-base", current, latest)
        report["status"] = "newer" if base == current else "local_ahead" if base == latest else "diverged"
        report["changes"] = clean(git(root, "--no-pager", "log", "-8", "--format=%h %s", current + ".." + latest))
    return report


def version_key(value):
    if len(str(value)) > 200:
        return None
    m = VERSION.fullmatch(str(value))
    if not m:
        return None
    digits = tuple(int(v) for v in m.group(1).split("."))
    pre = m.group(2)
    if pre and any(not part for part in pre.split(".")):
        return None
    parts = tuple((0, int(p)) if p.isdecimal() else (1, p) for p in pre.split(".")) if pre else ()
    return (digits + (0,) * (4-len(digits)), not bool(pre), parts)


def release_status(installed, tag):
    if installed == tag:
        return "current"
    a, b = version_key(installed), version_key(tag)
    if a is None or b is None:
        return "manual_comparison_required"
    return "newer" if b > a else "local_newer" if a > b else "current"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise UpdateError("Unexpected redirect from release metadata endpoint.")


def release(channel, installed):
    if OFFLINE_ONLY or not PUBLIC:
        raise UpdateError("Public release discovery is disabled; use an authorized local checkout or an offline package.")
    url = f"https://api.github.com/repos/{PROJECT}/releases?per_page=30"
    req = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json", "User-Agent": "Portfolio-Update-Check/1"})
    try:
        with urllib.request.build_opener(NoRedirect()).open(req, timeout=8) as res:
            raw = res.read(1_048_577)
        if len(raw) > 1_048_576:
            raise UpdateError("Release metadata exceeds size limit.")
        data = json.loads(raw)
    except (OSError, ValueError, urllib.error.URLError) as exc:
        raise UpdateError("Release check unavailable; keep using the installed copy.") from exc
    if not isinstance(data, list):
        raise UpdateError("Unexpected release metadata.")
    candidates = [r for r in data if isinstance(r, dict) and r.get("draft") is False
                  and r.get("prerelease") is (channel == "preview") and isinstance(r.get("tag_name"), str)]
    if not candidates:
        return {"project": PROJECT, "channel": channel, "status": "no_published_release", "installation": "not performed"}
    # GitHub returns newest releases first. Use version ordering only when every tag is comparable.
    candidate = max(candidates, key=lambda r: version_key(r["tag_name"])) if all(version_key(r["tag_name"]) is not None for r in candidates) else candidates[0]
    tag = candidate["tag_name"]
    return {"project": PROJECT, "channel": channel, "installed": installed, "available": clean(tag, 200),
            "status": release_status(installed, tag), "changes": clean(candidate.get("body") or ""),
            "integrity": "not verified; metadata only", "installation": "not performed",
            "release_page": f"https://github.com/{PROJECT}/releases"}


def bounded(path, limit):
    with Path(path).open("rb") as f:
        data = f.read(limit + 1)
    if len(data) > limit:
        raise UpdateError("Verification input exceeds size limit.")
    return data


def parse_unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise UpdateError("Duplicate manifest key.")
        result[key] = value
    return result


def verify(package, manifest, signature, key, pin, channel, tag, platform, architecture):
    """Verify exact manifest bytes with an independently pinned PEM public key; no extraction."""
    key_bytes = bounded(key, 16384)
    if not DIGEST.fullmatch(pin) or not hmac.compare_digest(hashlib.sha256(key_bytes).hexdigest(), pin):
        raise UpdateError("Trusted public key fingerprint does not match.")
    manifest_bytes = bounded(manifest, 32768)
    sig_bytes = bounded(signature, 16384)
    with tempfile.TemporaryDirectory(prefix="portfolio-verify-") as tmp:
        root = Path(tmp)
        (root / "key.pem").write_bytes(key_bytes)
        (root / "manifest.json").write_bytes(manifest_bytes)
        (root / "manifest.sig").write_bytes(sig_bytes)
        try:
            # Verification uses only fixed options and private temporary files, never package code.
            result = subprocess.run([executable("openssl"), "dgst", "-sha256", "-verify", str(root / "key.pem"),  # nosec B603
                                     "-signature", str(root / "manifest.sig"), str(root / "manifest.json")],
                                    check=False, capture_output=True, timeout=15)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise UpdateError("OpenSSL verification is unavailable.") from exc
        if result.returncode:
            raise UpdateError("Manifest signature is invalid.")
    try:
        data = json.loads(manifest_bytes, object_pairs_hook=parse_unique)
    except (UnicodeError, ValueError) as exc:
        raise UpdateError("Invalid signed manifest.") from exc
    expected = {"schema": 1, "project": PROJECT, "channel": channel, "tag": tag,
                "platform": platform, "architecture": architecture}
    if (not isinstance(data, dict) or type(data.get("schema")) is not int
            or any(data.get(k) != v for k, v in expected.items())):
        raise UpdateError("Manifest does not match the selected project, channel, version, platform or architecture.")
    name, digest, size = data.get("name"), data.get("sha256"), data.get("size")
    if (not isinstance(name, str) or not SAFE_NAME.fullmatch(name) or name.endswith((".", " "))
            or name in (".", "..") or Path(package).name != name
            or not isinstance(digest, str) or not DIGEST.fullmatch(digest)
            or type(size) is not int or size <= 0):
        raise UpdateError("Invalid package identity in manifest.")
    h, total = hashlib.sha256(), 0
    with Path(package).open("rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            total += len(block)
            if total > size:
                raise UpdateError("Package exceeds signed size.")
            h.update(block)
    if total != size or not hmac.compare_digest(h.hexdigest(), digest):
        raise UpdateError("Package size or SHA-256 does not match the signed manifest.")
    return {"project": PROJECT, "tag": tag, "channel": channel, "status": "verified",
            "sha256": digest, "installation": "not performed; use the documented platform installer"}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    check = commands.add_parser("source", help="Explicitly compare official main; optional object-only preview.")
    check.add_argument("--root", default=".")
    check.add_argument("--preview", action="store_true")
    latest = commands.add_parser("release", help="Explicitly inspect published public release metadata.")
    latest.add_argument("--channel", choices=("stable", "preview"), default="stable")
    latest.add_argument("--installed", required=True)
    offline = commands.add_parser("verify", help="Verify an offline package; never install it.")
    for name in ("package", "manifest", "signature", "key", "trusted-key-sha256", "tag", "platform", "architecture"):
        offline.add_argument("--" + name, required=True)
    offline.add_argument("--channel", choices=("stable", "preview"), default="stable")
    args = parser.parse_args(argv)
    try:
        if args.command == "source":
            result = source(args.root, args.preview)
        elif args.command == "release":
            result = release(args.channel, args.installed)
        else:
            result = verify(args.package, args.manifest, args.signature, args.key, args.trusted_key_sha256,
                            args.channel, args.tag, args.platform, args.architecture)
        print(json.dumps(result, indent=2, ensure_ascii=True))
        return 0
    except (UpdateError, OSError) as exc:
        print(json.dumps({"project": PROJECT, "status": "unavailable_or_refused",
                          "message": clean(exc), "installation": "not performed"}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
