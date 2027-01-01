"""Static-first, never-executes artifact triage analyzer.

This module inspects raw bytes from files, read-only quarantine bundles, or
uploads without ever executing, loading as code, or invoking the analyzed
artifact.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import io
import json
import math
import os
import re
import shutil
import stat
import struct
import subprocess
import tempfile
import zipfile
from collections import Counter
from itertools import islice
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

DEFAULT_MAX_FILE_SIZE = 50 * 1024 * 1024  # 50 MiB
DEFAULT_MIN_STRING_LEN = 4
DEFAULT_MAX_STRINGS = 500
DEFAULT_MAX_BUNDLE_MEMBERS = 50
DEFAULT_MAX_BUNDLE_UNCOMPRESSED = 50 * 1024 * 1024  # 50 MiB zip-bomb cap

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_RULES_DIR = REPO_ROOT / "rules"

CASE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
ASCII_STRING_RE = re.compile(rb"[\x20-\x7e]{4,}")
UTF16LE_STRING_RE = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")
URL_RE = re.compile(
    r"\b(?:https?|ftp|hxxps?)://[A-Za-z0-9._~:/?#\[\]@!$&'*+,;=%-]{3,256}",
    re.IGNORECASE,
)
IPV4_RE = re.compile(
    r"(?<![0-9.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![0-9.])"
)

SUSPICIOUS_TOKENS = (
    "powershell",
    "cmd.exe",
    "wscript",
    "cscript",
    "mshta",
    "rundll32",
    "regsvr32",
    "certutil",
    "bitsadmin",
    "VirtualAlloc",
    "VirtualAllocEx",
    "WriteProcessMemory",
    "CreateRemoteThread",
    "NtUnmapViewOfSection",
    "QueueUserAPC",
    "LoadLibrary",
    "GetProcAddress",
    "WinExec",
    "ShellExecute",
    "IsDebuggerPresent",
    "SetWindowsHookEx",
    "OpenProcess",
    "URLDownloadToFile",
    "InternetOpen",
    "chmod +x",
    "/bin/sh",
    "/bin/bash",
    "curl ",
    "wget ",
    "base64",
    "FromBase64String",
    "Invoke-Expression",
    "IEX",
)

SCRIPT_EXTENSIONS = {
    ".sh",
    ".bash",
    ".zsh",
    ".py",
    ".ps1",
    ".psm1",
    ".bat",
    ".cmd",
    ".vbs",
    ".js",
    ".jse",
    ".wsf",
    ".hta",
    ".pl",
    ".rb",
    ".php",
}

MACHO_MAGICS = {
    b"\xfe\xed\xfa\xce": "Mach-O 32-bit (big-endian)",
    b"\xce\xfa\xed\xfe": "Mach-O 32-bit (little-endian)",
    b"\xfe\xed\xfa\xcf": "Mach-O 64-bit (big-endian)",
    b"\xcf\xfa\xed\xfe": "Mach-O 64-bit (little-endian)",
    b"\xca\xfe\xba\xbe": "Mach-O Universal / Fat binary",
    b"\xbe\xba\xfe\xca": "Mach-O Universal / Fat binary (swapped)",
}

ELF_MACHINE_MAP = {
    0x03: "x86 (EM_386)",
    0x28: "ARM (EM_ARM)",
    0x3E: "x86-64 (EM_X86_64)",
    0xB7: "AArch64 (EM_AARCH64)",
    0xF3: "RISC-V (EM_RISCV)",
}

ELF_TYPE_MAP = {
    0: "NONE",
    1: "REL (Relocatable)",
    2: "EXEC (Executable)",
    3: "DYN (Shared/PIE)",
    4: "CORE",
}

MACHO_CPUTYPE_MAP = {
    7: "x86",
    0x01000007: "x86_64",
    12: "ARM",
    0x0100000C: "ARM64",
}

MACHO_FILETYPE_MAP = {
    1: "MH_OBJECT",
    2: "MH_EXECUTE",
    6: "MH_DYLIB",
    8: "MH_BUNDLE",
}


def sanitize_filename(name: str) -> str:
    """Return a safe single-segment filename without directory components."""
    base = os.path.basename(name or "artifact.bin").strip()
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", base)
    if not cleaned or cleaned in {".", ".."}:
        return "artifact.bin"
    return cleaned[:128]


def validate_case_id(case_id: str) -> str:
    """Validate that a case ID cannot escape the cases directory."""
    if not isinstance(case_id, str) or not CASE_ID_RE.match(case_id):
        raise ValueError("Invalid case_id: must match ^[A-Za-z0-9_-]{1,64}$")
    return case_id


def _write_nonexec_temp(data: bytes, prefix: str) -> str:
    """Write raw sample bytes to a 0o600 non-executable temporary file."""
    with tempfile.NamedTemporaryFile(prefix=prefix, suffix=".bin", delete=False) as tf:
        tf.write(data)
        tmp_path = tf.name
    try:
        os.chmod(tmp_path, 0o600)
    except OSError:
        pass
    return tmp_path


def compute_hashes(data: bytes) -> Dict[str, str]:
    """Compute cryptographic digests for the artifact bytes."""
    return {
        "sha256": hashlib.sha256(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "md5": hashlib.md5(data).hexdigest(),
    }


def compute_ssdeep_optional(data: bytes) -> Dict[str, Any]:
    """Compute ssdeep fuzzy hash via python-ssdeep or ssdeep CLI if installed."""
    try:
        import ssdeep  # type: ignore

        return {
            "available": True,
            "engine": "python-ssdeep",
            "hash": str(ssdeep.hash(data)),
        }
    except ImportError:
        pass
    except Exception as exc:
        return {
            "available": True,
            "engine": "python-ssdeep",
            "hash": None,
            "reason": f"ssdeep failed: {exc}",
        }

    ssdeep_bin = shutil.which("ssdeep")
    if not ssdeep_bin:
        return {
            "available": False,
            "engine": None,
            "hash": None,
            "reason": "ssdeep library and CLI not installed (optional dependency)",
        }

    tmp_path = None
    try:
        tmp_path = _write_nonexec_temp(data, "kairos_ssdeep_")
        proc = subprocess.run(
            [ssdeep_bin, "-s", tmp_path],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if proc.returncode != 0:
            return {
                "available": True,
                "engine": "ssdeep-cli",
                "hash": None,
                "reason": (proc.stderr or proc.stdout or "ssdeep exited non-zero").strip()[:200],
            }
        # ssdeep output format: header line, then "<hash>,\"<path>\""
        lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
        for ln in lines[1:]:
            if "," in ln:
                fuzzy = ln.split(",", 1)[0].strip()
                return {"available": True, "engine": "ssdeep-cli", "hash": fuzzy}
        return {
            "available": True,
            "engine": "ssdeep-cli",
            "hash": None,
            "reason": "Could not parse ssdeep CLI output",
        }
    except Exception as exc:
        return {
            "available": True,
            "engine": "ssdeep-cli",
            "hash": None,
            "reason": f"ssdeep CLI error: {exc}",
        }
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def compute_shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy in bits per byte (range 0.0 to 8.0)."""
    if not data:
        return 0.0
    length = len(data)
    counts = Counter(data)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 4)


def classify_entropy(entropy: float) -> str:
    """Provide a human-readable classification for Shannon entropy."""
    if entropy >= 7.2:
        return "high (possibly packed, compressed, or encrypted)"
    if entropy >= 6.0:
        return "elevated (compiled binary or structured binary data)"
    if entropy >= 3.5:
        return "normal (text, script, or standard executable)"
    return "low (sparse, repetitive, or padded data)"


def _is_likely_text(sample: bytes) -> bool:
    if not sample:
        return True
    if b"\x00" in sample:
        return False
    printable = sum(1 for b in sample if b in (9, 10, 13) or 32 <= b <= 126)
    return (printable / len(sample)) >= 0.85


def detect_file_cli_optional(data: bytes) -> Optional[str]:
    """Optionally run `file -b -- <tmp>` if the POSIX `file` CLI is available."""
    file_bin = shutil.which("file")
    if not file_bin:
        return None
    tmp_path = None
    try:
        tmp_path = _write_nonexec_temp(data, "kairos_file_")
        proc = subprocess.run(
            [file_bin, "-b", "--", tmp_path],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip()[:256]
    except Exception:
        return None
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
    return None


def detect_file_type(
    data: bytes,
    filename: str = "",
    *,
    use_file_cli: bool = True,
) -> Dict[str, Any]:
    """Detect file type using magic bytes, safe static heuristics, and optional `file` CLI."""
    ext = Path(filename).suffix.lower() if filename else ""
    result: Dict[str, Any]

    if len(data) >= 2 and data[:2] == b"MZ":
        detail = "Windows PE/DOS executable (MZ header)"
        if len(data) >= 0x40:
            pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
            if 0 <= pe_offset <= len(data) - 4 and data[pe_offset : pe_offset + 4] == b"PE\x00\x00":
                detail = "Windows Portable Executable (PE)"
        result = {"category": "PE", "description": detail, "magic_hex": data[:4].hex()}
    elif len(data) >= 4 and data[:4] == b"\x7fELF":
        bits = "64-bit" if len(data) > 4 and data[4] == 2 else "32-bit"
        result = {
            "category": "ELF",
            "description": f"ELF {bits} executable/object",
            "magic_hex": data[:4].hex(),
        }
    elif len(data) >= 4 and data[:4] in MACHO_MAGICS:
        result = {
            "category": "Mach-O",
            "description": MACHO_MAGICS[data[:4]],
            "magic_hex": data[:4].hex(),
        }
    elif len(data) >= 4 and data[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
        result = {
            "category": "ZIP",
            "description": "ZIP archive (or quarantine bundle / Office / JAR / APK)",
            "magic_hex": data[:4].hex(),
        }
    elif data.startswith(b"%PDF-"):
        version = data[5:8].decode("ascii", errors="replace")
        result = {
            "category": "PDF",
            "description": f"PDF document (header {version})",
            "magic_hex": data[:5].hex(),
        }
    elif data.startswith(b"#!"):
        first_line = data.splitlines()[0][:80].decode("ascii", errors="replace")
        result = {
            "category": "Script",
            "description": f"Script with shebang ({first_line})",
            "magic_hex": data[:4].hex(),
        }
    else:
        sample = data[:4096]
        if _is_likely_text(sample):
            text_preview = sample.decode("utf-8", errors="ignore").lower()
            script_markers = (
                "function ",
                "import ",
                "def ",
                "powershell",
                "param(",
                "@echo off",
                "setlocal",
                "var ",
                "const ",
                "#!/",
                "<?php",
                "<script",
            )
            if ext in SCRIPT_EXTENSIONS or any(m in text_preview for m in script_markers):
                result = {
                    "category": "Script",
                    "description": f"Text script ({ext or 'heuristic match'})",
                    "magic_hex": data[:4].hex(),
                }
            else:
                result = {
                    "category": "Text",
                    "description": "Plain text / structured text artifact",
                    "magic_hex": data[:4].hex(),
                }
        else:
            result = {
                "category": "Unknown",
                "description": "Unknown binary format",
                "magic_hex": data[:4].hex(),
            }

    file_cli_out = detect_file_cli_optional(data) if use_file_cli else None
    result["file_cli"] = file_cli_out
    return result


def inspect_quarantine_bundle(data: bytes, filename: str = "") -> Dict[str, Any]:
    """Safely inspect a ZIP quarantine bundle in memory without extracting to disk."""
    if len(data) < 4 or data[:4] not in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
        return {"is_bundle": False, "members": [], "manifest": None}

    try:
        zf = zipfile.ZipFile(io.BytesIO(data), mode="r")
    except Exception as exc:
        return {
            "is_bundle": False,
            "error": f"Not a readable ZIP archive: {exc}",
            "members": [],
            "manifest": None,
        }

    members: List[Dict[str, Any]] = []
    manifest: Optional[Dict[str, Any]] = None
    total_uncompressed = 0
    truncated = False
    zip_bomb_detected = False
    max_single_member = 10 * 1024 * 1024

    with zf:
        infos = zf.infolist()
        if len(infos) > DEFAULT_MAX_BUNDLE_MEMBERS:
            truncated = True
        for info in infos[:DEFAULT_MAX_BUNDLE_MEMBERS]:
            if info.is_dir():
                continue
            member_name = info.filename[:256]
            suspicious_path = (
                member_name.startswith("/")
                or member_name.startswith("\\")
                or ".." in Path(member_name.replace("\\", "/")).parts
            )
            member_entry: Dict[str, Any] = {
                "name": member_name,
                "compressed_size": info.compress_size,
                "uncompressed_size": info.file_size,
                "encrypted": bool(info.flag_bits & 0x1),
                "suspicious_path": suspicious_path,
                "sha256": None,
                "file_type": None,
            }
            remaining_budget = DEFAULT_MAX_BUNDLE_UNCOMPRESSED - total_uncompressed
            if not member_entry["encrypted"] and remaining_budget > 0:
                read_limit = min(max_single_member, remaining_budget)
                try:
                    with zf.open(info, mode="r") as mf:
                        raw = mf.read(read_limit + 1)
                    if len(raw) > read_limit:
                        zip_bomb_detected = True
                        member_entry["read_error"] = (
                            f"Decompressed size exceeded safe limit ({read_limit} bytes); aborted"
                        )
                        total_uncompressed = DEFAULT_MAX_BUNDLE_UNCOMPRESSED
                    else:
                        total_uncompressed += len(raw)
                        member_entry["actual_uncompressed_size"] = len(raw)
                        member_entry["sha256"] = hashlib.sha256(raw).hexdigest()
                        ft = detect_file_type(raw, info.filename, use_file_cli=False)
                        member_entry["file_type"] = ft["category"]
                        base_lower = os.path.basename(info.filename).lower()
                        if base_lower in {"manifest.json", "quarantine.json", "metadata.json"} and manifest is None:
                            try:
                                parsed_manifest = json.loads(raw.decode("utf-8", errors="replace"))
                                if isinstance(parsed_manifest, dict):
                                    manifest = parsed_manifest
                            except Exception:
                                pass
                except Exception as exc:
                    member_entry["read_error"] = str(exc)[:120]
            members.append(member_entry)

    return {
        "is_bundle": True,
        "archive_name": sanitize_filename(filename),
        "member_count": len(members),
        "truncated": truncated,
        "zip_bomb_detected": zip_bomb_detected,
        "total_uncompressed_bytes": total_uncompressed,
        "manifest": manifest,
        "members": members,
    }


def extract_strings(
    data: bytes,
    min_length: int = DEFAULT_MIN_STRING_LEN,
    max_strings: int = DEFAULT_MAX_STRINGS,
) -> Dict[str, Any]:
    """Extract printable ASCII and UTF-16LE strings, URLs, IPv4s, and suspicious tokens."""
    ascii_re = (
        ASCII_STRING_RE
        if min_length == DEFAULT_MIN_STRING_LEN
        else re.compile(rb"[\x20-\x7e]{" + str(max(1, min_length)).encode() + rb",}")
    )
    utf16_re = (
        UTF16LE_STRING_RE
        if min_length == DEFAULT_MIN_STRING_LEN
        else re.compile(rb"(?:[\x20-\x7e]\x00){" + str(max(1, min_length)).encode() + rb",}")
    )

    seen: set[str] = set()
    all_strings: List[str] = []
    scan_cap = max(max_strings * 4, 2000)

    for match in ascii_re.finditer(data):
        if len(all_strings) >= scan_cap:
            break
        s = match.group(0)[:4096].decode("ascii", errors="ignore").strip()
        if len(s) >= min_length and s not in seen:
            seen.add(s)
            all_strings.append(s)

    for match in utf16_re.finditer(data):
        if len(all_strings) >= scan_cap:
            break
        s = match.group(0)[:8192].decode("utf-16le", errors="ignore").strip()
        if len(s) >= min_length and s not in seen:
            seen.add(s)
            all_strings.append(s)

    urls: List[str] = []
    seen_urls: set[str] = set()
    ips: List[str] = []
    seen_ips: set[str] = set()
    suspicious_hits: List[Dict[str, str]] = []
    seen_suspicious: set[Tuple[str, str]] = set()

    for s in all_strings:
        for url in URL_RE.findall(s):
            url = url.rstrip(".,;:'\"])")
            if url and url not in seen_urls:
                seen_urls.add(url)
                urls.append(url)
        for ip in IPV4_RE.findall(s):
            if ip not in seen_ips:
                seen_ips.add(ip)
                ips.append(ip)
        s_lower = s.lower()
        for token in SUSPICIOUS_TOKENS:
            if token.lower() in s_lower:
                key = (token, s[:160])
                if key not in seen_suspicious and len(suspicious_hits) < 100:
                    seen_suspicious.add(key)
                    suspicious_hits.append({"token": token, "context": s[:160]})

    return {
        "total_unique_count": len(all_strings),
        "truncated": len(all_strings) > max_strings,
        "strings": all_strings[:max_strings],
        "urls": urls[:200],
        "ips": ips[:200],
        "suspicious_indicators": suspicious_hits,
    }


def _parse_elf_header_pure(data: bytes) -> Dict[str, Any]:
    """Pure-Python minimal ELF header parser (fallback when lief is unavailable)."""
    if len(data) < 52 or data[:4] != b"\x7fELF":
        return {"error": "Truncated or invalid ELF header"}
    ei_class = data[4]
    ei_data = data[5]
    endian = "<" if ei_data == 1 else ">"
    bits = 64 if ei_class == 2 else 32

    if bits == 64 and len(data) >= 64:
        e_type, e_machine, _e_ver, e_entry, _e_phoff, _e_shoff, _e_flags, _e_ehsize, _e_phent, e_phnum, _e_shent, e_shnum = struct.unpack_from(
            f"{endian}HHIQQQIHHHHH", data, 16
        )
    elif bits == 32 and len(data) >= 52:
        e_type, e_machine, _e_ver, e_entry, _e_phoff, _e_shoff, _e_flags, _e_ehsize, _e_phent, e_phnum, _e_shent, e_shnum = struct.unpack_from(
            f"{endian}HHIIIIIHHHHH", data, 16
        )
    else:
        return {"error": f"Truncated ELF{bits} header ({len(data)} bytes)"}

    return {
        "format": "ELF",
        "engine": "builtin-header",
        "bits": bits,
        "endianness": "little" if ei_data == 1 else "big",
        "elf_type": ELF_TYPE_MAP.get(e_type, hex(e_type)),
        "machine": ELF_MACHINE_MAP.get(e_machine, hex(e_machine)),
        "entry_point": hex(e_entry),
        "program_header_count": int(e_phnum),
        "section_header_count": int(e_shnum),
        "sections": [],
        "imports": {},
        "exports": [],
    }


def _parse_macho_header_pure(data: bytes) -> Dict[str, Any]:
    """Pure-Python minimal Mach-O header parser (fallback when lief is unavailable)."""
    if len(data) < 28 or data[:4] not in MACHO_MAGICS:
        return {"error": "Truncated or invalid Mach-O header"}
    magic = data[:4]
    if magic in (b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca"):
        endian = ">" if magic == b"\xca\xfe\xba\xbe" else "<"
        nfat = struct.unpack_from(f"{endian}I", data, 4)[0] if len(data) >= 8 else 0
        return {
            "format": "Mach-O",
            "engine": "builtin-header",
            "universal_fat": True,
            "arch_count": int(nfat),
            "sections": [],
            "imports": {},
            "exports": [],
        }

    endian = "<" if magic in (b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe") else ">"
    bits = 64 if magic in (b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe") else 32
    cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags = struct.unpack_from(
        f"{endian}IIIIII", data, 4
    )
    return {
        "format": "Mach-O",
        "engine": "builtin-header",
        "bits": bits,
        "endianness": "little" if endian == "<" else "big",
        "machine": MACHO_CPUTYPE_MAP.get(cputype, hex(cputype)),
        "cpusubtype": hex(cpusubtype),
        "filetype": MACHO_FILETYPE_MAP.get(filetype, hex(filetype)),
        "load_command_count": int(ncmds),
        "sizeofcmds": int(sizeofcmds),
        "flags": hex(flags),
        "sections": [],
        "imports": {},
        "exports": [],
    }


def analyze_pe_optional(data: bytes, file_category: str) -> Dict[str, Any]:
    """Optionally parse PE structure with pefile if installed."""
    if file_category != "PE":
        return {"available": False, "applicable": False, "reason": "Artifact is not a PE binary"}

    try:
        import pefile  # type: ignore
    except ImportError:
        return {
            "available": False,
            "applicable": True,
            "reason": "pefile not installed (optional dependency)",
        }

    try:
        pe = pefile.PE(data=data, fast_load=False)
        try:
            sections = []
            for sec in pe.sections:
                sec_name = sec.Name.rstrip(b"\x00").decode("ascii", errors="replace")
                sections.append(
                    {
                        "name": sec_name,
                        "virtual_size": int(sec.Misc_VirtualSize),
                        "raw_size": int(sec.SizeOfRawData),
                        "entropy": round(float(sec.get_entropy()), 4),
                    }
                )

            imports: Dict[str, List[str]] = {}
            if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
                for entry in pe.DIRECTORY_ENTRY_IMPORT:
                    dll_name = entry.dll.decode("ascii", errors="replace")
                    funcs = []
                    for imp in entry.imports[:200]:
                        if imp.name:
                            funcs.append(imp.name.decode("ascii", errors="replace"))
                        else:
                            funcs.append(f"ordinal_{imp.ordinal}")
                    imports[dll_name] = funcs

            exports: List[str] = []
            if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
                for sym in pe.DIRECTORY_ENTRY_EXPORT.symbols[:200]:
                    if sym.name:
                        exports.append(sym.name.decode("ascii", errors="replace"))

            imphash = ""
            try:
                imphash = pe.get_imphash()
            except Exception:
                imphash = ""

            return {
                "available": True,
                "applicable": True,
                "format": "PE",
                "engine": "pefile",
                "machine": hex(pe.FILE_HEADER.Machine),
                "timestamp": int(pe.FILE_HEADER.TimeDateStamp),
                "entry_point": hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint),
                "imphash": imphash,
                "sections": sections,
                "imports": imports,
                "exports": exports,
            }
        finally:
            pe.close()
    except Exception as exc:
        return {
            "available": True,
            "applicable": True,
            "format": "PE",
            "engine": "pefile",
            "error": f"PE parsing failed (possibly malformed or synthetic header): {exc}",
            "sections": [],
            "imports": {},
            "exports": [],
        }


def analyze_binary_optional(
    data: bytes,
    file_category: str,
    pe_info: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Parse PE, ELF, or Mach-O headers, sections, and imports via pefile/lief or builtin fallback."""
    if file_category not in {"PE", "ELF", "Mach-O"}:
        return {
            "available": False,
            "applicable": False,
            "format": file_category,
            "reason": "Artifact is not a PE, ELF, or Mach-O binary",
            "sections": [],
            "imports": {},
            "exports": [],
        }

    if file_category == "PE" and pe_info and pe_info.get("available") and not pe_info.get("error"):
        return dict(pe_info)

    # Keep the deterministic header fields when optional LIEF enriches the report.
    header = (_parse_elf_header_pure(data) if file_category == "ELF" else
              _parse_macho_header_pure(data) if file_category == "Mach-O" else {})
    lief_error = None
    # Try LIEF for ELF, Mach-O, or PE fallback
    try:
        import lief  # type: ignore

        binary = lief.parse(list(data))
        if binary is not None:
            sections = []
            for sec in islice(getattr(binary, "sections", []), 64):
                sec_bytes = bytes(getattr(sec, "content", b""))
                sections.append(
                    {
                        "name": str(getattr(sec, "name", "")),
                        "virtual_size": int(getattr(sec, "virtual_size", getattr(sec, "size", 0))),
                        "raw_size": int(getattr(sec, "size", len(sec_bytes))),
                        "entropy": round(float(getattr(sec, "entropy", compute_shannon_entropy(sec_bytes))), 4),
                    }
                )

            imports: Dict[str, List[str]] = {}
            if file_category == "PE" and hasattr(binary, "imports"):
                for lib in islice(binary.imports, 50):
                    imports[str(lib.name)] = [str(e.name or f"ordinal_{e.ordinal}") for e in islice(lib.entries, 200)]
            elif hasattr(binary, "imported_functions"):
                libs = [str(lib) for lib in islice(getattr(binary, "libraries", []), 30)]
                funcs = [str(getattr(f, "name", f)) for f in islice(binary.imported_functions, 200)]
                if libs or funcs:
                    imports["imported_symbols"] = funcs
                    if libs:
                        imports["shared_libraries"] = libs

            exports: List[str] = []
            if hasattr(binary, "exported_functions"):
                exports = [str(getattr(f, "name", f)) for f in islice(binary.exported_functions, 200)]

            return {
                **header,
                "available": True,
                "applicable": True,
                "format": file_category,
                "engine": "lief",
                "entry_point": header.get("entry_point", hex(int(getattr(binary, "entrypoint", 0)))),
                "sections": sections,
                "imports": imports,
                "exports": exports,
            }
    except ImportError:
        pass
    except Exception as exc:
        if file_category == "PE" and pe_info:
            return dict(pe_info)
        lief_error = f"LIEF parsing failed: {exc}"
        if file_category == "PE":
            return {"available": True, "applicable": True, "format": file_category,
                    "engine": "lief", "error": lief_error, "sections": [], "imports": {}, "exports": []}

    # Built-in header fallbacks when lief/pefile are unavailable
    if file_category == "ELF":
        parsed = dict(header)
        if lief_error:
            parsed["lief_error"] = lief_error
        parsed["available"] = True
        parsed["applicable"] = True
        return parsed

    if file_category == "Mach-O":
        parsed = dict(header)
        if lief_error:
            parsed["lief_error"] = lief_error
        parsed["available"] = True
        parsed["applicable"] = True
        return parsed

    return pe_info or {
        "available": False,
        "applicable": True,
        "format": file_category,
        "reason": "Neither pefile nor lief is installed",
        "sections": [],
        "imports": {},
        "exports": [],
    }


def _collect_yara_rule_files(rules_path: Path) -> List[Path]:
    if rules_path.is_file():
        return [rules_path]
    if rules_path.is_dir():
        return [
            p
            for p in sorted(rules_path.iterdir())
            if p.is_file() and p.suffix.lower() in {".yar", ".yara"}
        ]
    return []


def run_yara_optional(data: bytes, rules_path: Optional[Path] = None) -> Dict[str, Any]:
    """Optionally scan raw bytes with yara-python or `yara` CLI if installed."""
    if not rules_path or not rules_path.exists():
        return {
            "available": bool(shutil.which("yara")),
            "status": "no_rules",
            "reason": "No YARA rules path provided or path does not exist",
            "matches": [],
        }

    rule_files = _collect_yara_rule_files(rules_path)
    if not rule_files:
        return {
            "available": bool(shutil.which("yara")),
            "status": "no_rules",
            "reason": f"No .yar/.yara files found in {rules_path}",
            "matches": [],
        }

    # 1. Prefer yara-python if installed
    try:
        import yara  # type: ignore

        if rules_path.is_dir():
            compiled = yara.compile(filepaths={p.stem: str(p) for p in rule_files})
        else:
            compiled = yara.compile(filepath=str(rules_path))

        raw_matches = compiled.match(data=data, timeout=15)
        matches = [
            {
                "rule": m.rule,
                "namespace": m.namespace,
                "tags": list(m.tags),
                "meta": dict(m.meta) if m.meta else {},
            }
            for m in raw_matches
        ]
        return {
            "available": True,
            "engine": "yara-python",
            "status": "scanned",
            "rules_source": str(rules_path),
            "rules_count": len(rule_files),
            "matches": matches,
        }
    except ImportError:
        pass
    except Exception as exc:
        return {
            "available": True,
            "engine": "yara-python",
            "status": "error",
            "reason": f"YARA scan failed: {exc}",
            "matches": [],
        }

    # 2. Fall back to `yara` CLI on PATH (common on Kali Linux)
    yara_bin = shutil.which("yara")
    if not yara_bin:
        return {
            "available": False,
            "engine": None,
            "status": "unavailable",
            "reason": "Neither yara-python nor yara CLI is installed (optional dependency)",
            "matches": [],
        }

    tmp_path = None
    try:
        tmp_path = _write_nonexec_temp(data, "kairos_yara_")

        matches: List[Dict[str, Any]] = []
        for rf in rule_files:
            proc = subprocess.run(
                [yara_bin, "-g", "-m", str(rf), tmp_path],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            if proc.returncode != 0:
                continue
            for line in proc.stdout.splitlines():
                line = line.strip()
                if not line:
                    continue
                # Format: RuleName [tag1,tag2] [key="val",...] /tmp/...
                rule_name = line.split(" ", 1)[0]
                bracket_groups = re.findall(r"\[([^\]]*)\]", line)
                tags = [t.strip() for t in bracket_groups[0].split(",") if t.strip()] if len(bracket_groups) >= 1 else []
                meta: Dict[str, str] = {}
                if len(bracket_groups) >= 2:
                    for kv in re.findall(r'([A-Za-z0-9_]+)=("([^"]*)"|[^,\s]+)', bracket_groups[1]):
                        meta[kv[0]] = kv[2] if kv[2] else kv[1]
                matches.append(
                    {
                        "rule": rule_name,
                        "namespace": rf.stem,
                        "tags": tags,
                        "meta": meta,
                    }
                )

        return {
            "available": True,
            "engine": "yara-cli",
            "status": "scanned",
            "rules_source": str(rules_path),
            "rules_count": len(rule_files),
            "matches": matches,
        }
    except Exception as exc:
        return {
            "available": True,
            "engine": "yara-cli",
            "status": "error",
            "reason": f"YARA CLI scan failed: {exc}",
            "matches": [],
        }
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def run_capa_optional(
    data: bytes,
    file_category: str,
    enable_capa: bool = True,
) -> Dict[str, Any]:
    """Optionally run Mandiant FLARE CAPA static analysis if installed on PATH.

    CAPA performs pure static analysis and never executes the target binary.
    """
    if not enable_capa:
        return {
            "available": False,
            "status": "disabled",
            "reason": "CAPA scan disabled by caller",
            "capabilities": [],
        }

    if file_category not in {"PE", "ELF"}:
        return {
            "available": False,
            "status": "not_applicable",
            "reason": f"CAPA typically applies to PE/ELF binaries (got {file_category})",
            "capabilities": [],
        }

    capa_bin = shutil.which("capa")
    if not capa_bin:
        return {
            "available": False,
            "status": "unavailable",
            "reason": "capa CLI not installed on PATH (optional dependency)",
            "capabilities": [],
        }

    tmp_path = None
    try:
        tmp_path = _write_nonexec_temp(data, "kairos_capa_")

        proc = subprocess.run(
            [capa_bin, "--json", tmp_path],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        if proc.returncode != 0:
            return {
                "available": True,
                "status": "error",
                "reason": (proc.stderr or proc.stdout or "capa exited non-zero").strip()[:400],
                "capabilities": [],
            }

        parsed = json.loads(proc.stdout)
        rules = parsed.get("rules", {})
        capabilities = []
        for rule_name, rule_info in list(rules.items())[:100]:
            meta = rule_info.get("meta", {})
            capabilities.append(
                {
                    "name": rule_name,
                    "namespace": meta.get("namespace", ""),
                    "attck": meta.get("attack", meta.get("att&ck", [])),
                    "mbc": meta.get("mbc", []),
                }
            )
        return {
            "available": True,
            "status": "scanned",
            "capabilities": capabilities,
        }
    except Exception as exc:
        return {
            "available": True,
            "status": "error",
            "reason": f"CAPA execution failed: {exc}",
            "capabilities": [],
        }
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def build_heuristic_flags(
    file_type: Dict[str, Any],
    entropy: float,
    strings_info: Dict[str, Any],
    yara_info: Dict[str, Any],
    capa_info: Dict[str, Any],
) -> List[str]:
    """Generate deterministic static triage flags without executing the artifact."""
    flags: List[str] = []
    if entropy >= 7.2:
        flags.append("High Shannon entropy (>= 7.2): possible packing, encryption, or compression")
    if strings_info["urls"]:
        flags.append(f"Embedded URLs detected ({len(strings_info['urls'])})")
    if strings_info["ips"]:
        flags.append(f"Embedded IPv4 addresses detected ({len(strings_info['ips'])})")
    if strings_info["suspicious_indicators"]:
        tokens = sorted({item["token"] for item in strings_info["suspicious_indicators"]})
        flags.append(f"Suspicious API/command tokens found: {', '.join(tokens[:8])}")
    if yara_info.get("matches"):
        flags.append(f"YARA rule matches: {len(yara_info['matches'])}")
    if capa_info.get("capabilities"):
        flags.append(f"CAPA capabilities identified: {len(capa_info['capabilities'])}")
    if file_type["category"] in {"PE", "ELF", "Mach-O", "Script"} and not flags:
        flags.append(f"Executable/script artifact ({file_type['category']}) with no obvious static flags")
    return flags


def get_tool_status(rules_dir: Optional[Path] = None) -> Dict[str, Any]:
    """Report availability of local offline static analysis tools."""
    def _has_mod(name: str) -> bool:
        try:
            __import__(name)
            return True
        except ImportError:
            return False

    effective_rules = rules_dir if rules_dir is not None else DEFAULT_RULES_DIR
    rule_files = _collect_yara_rule_files(effective_rules) if effective_rules.exists() else []

    return {
        "file_cli": bool(shutil.which("file")),
        "ssdeep_python": _has_mod("ssdeep"),
        "ssdeep_cli": bool(shutil.which("ssdeep")),
        "pefile": _has_mod("pefile"),
        "lief": _has_mod("lief"),
        "yara_python": _has_mod("yara"),
        "yara_cli": bool(shutil.which("yara")),
        "capa_cli": bool(shutil.which("capa")),
        "yara_rules_dir": str(effective_rules),
        "yara_rules_count": len(rule_files),
    }


def analyze_bytes(
    data: bytes,
    filename: str = "artifact.bin",
    *,
    yara_rules_path: Optional[Path] = DEFAULT_RULES_DIR,
    enable_capa: bool = True,
    max_file_size: int = DEFAULT_MAX_FILE_SIZE,
    min_string_len: int = DEFAULT_MIN_STRING_LEN,
    max_strings: int = DEFAULT_MAX_STRINGS,
    case_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Perform complete static triage on raw bytes without ever executing them."""
    if len(data) > max_file_size:
        raise ValueError(
            f"Artifact size ({len(data)} bytes) exceeds limit ({max_file_size} bytes)"
        )

    safe_name = sanitize_filename(filename)
    hashes = compute_hashes(data)
    ssdeep_info = compute_ssdeep_optional(data)
    now_utc = _dt.datetime.now(_dt.timezone.utc)
    if case_id is None:
        case_id = f"{now_utc.strftime('%Y%m%dT%H%M%SZ')}_{hashes['sha256'][:12]}"
    else:
        case_id = validate_case_id(case_id)

    file_type = detect_file_type(data, safe_name)
    entropy = compute_shannon_entropy(data)
    strings_info = extract_strings(data, min_length=min_string_len, max_strings=max_strings)
    pe_info = analyze_pe_optional(data, file_type["category"])
    binary_info = analyze_binary_optional(data, file_type["category"], pe_info=pe_info)
    bundle_info = inspect_quarantine_bundle(data, safe_name)
    yara_info = run_yara_optional(data, yara_rules_path)
    capa_info = run_capa_optional(data, file_type["category"], enable_capa=enable_capa)
    flags = build_heuristic_flags(file_type, entropy, strings_info, yara_info, capa_info)

    return {
        "schema_version": "1.1",
        "case_id": case_id,
        "timestamp_utc": now_utc.isoformat(),
        "static_only": True,
        "artifact": {
            "filename": safe_name,
            "size_bytes": len(data),
            "hashes": hashes,
            "ssdeep": ssdeep_info,
            "file_type": file_type,
            "shannon_entropy": entropy,
            "entropy_classification": classify_entropy(entropy),
        },
        "heuristic_flags": flags,
        "strings": strings_info,
        "pe_analysis": pe_info,
        "binary_analysis": binary_info,
        "quarantine_bundle": bundle_info,
        "yara": yara_info,
        "capa": capa_info,
    }


def analyze_file(
    file_path: Path | str,
    *,
    yara_rules_path: Optional[Path] = DEFAULT_RULES_DIR,
    enable_capa: bool = True,
    max_file_size: int = DEFAULT_MAX_FILE_SIZE,
    case_id: Optional[str] = None,
    allowed_roots: Optional[List[Path | str]] = None,
) -> Dict[str, Any]:
    """Read a regular file safely as raw bytes (read-only, no symlinks/devices) and perform static triage."""
    path = Path(file_path)
    if path.is_symlink():
        raise ValueError(f"Refusing to read symbolic link: {path}")

    resolved = path.resolve()
    if allowed_roots:
        roots = [Path(r).resolve() for r in allowed_roots]
        if not any(root == resolved or root in resolved.parents for root in roots):
            raise PermissionError(
                f"Path {resolved} is outside allowed read-only intake roots"
            )

    if not path.exists():
        raise FileNotFoundError(f"Artifact file not found: {path}")

    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(resolved), flags)
    except OSError as exc:
        raise PermissionError(f"Unable to safely open artifact read-only: {exc}") from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Refusing non-regular file (device/FIFO/directory): {path}")
        if st.st_size > max_file_size:
            raise ValueError(f"Artifact size ({st.st_size} bytes) exceeds limit ({max_file_size} bytes)")
        with os.fdopen(fd, "rb", closefd=False) as f:
            data = f.read(max_file_size + 1)
    finally:
        os.close(fd)

    if len(data) > max_file_size:
        raise ValueError(f"Artifact size ({len(data)} bytes) exceeds limit ({max_file_size} bytes)")

    return analyze_bytes(
        data,
        filename=path.name,
        yara_rules_path=yara_rules_path,
        enable_capa=enable_capa,
        max_file_size=max_file_size,
        case_id=case_id,
    )


def render_markdown_report(report: Dict[str, Any]) -> str:
    """Render a structured Markdown case report from a triage JSON dictionary."""
    art = report["artifact"]
    hashes = art["hashes"]
    ssdeep_info = art.get("ssdeep", {})
    ft = art["file_type"]
    strings_info = report["strings"]
    pe = report.get("pe_analysis", {})
    binary = report.get("binary_analysis", pe)
    bundle = report.get("quarantine_bundle", {})
    yara_info = report["yara"]
    capa_info = report["capa"]

    lines = [
        f"# Kairos Triage Report — `{report['case_id']}`",
        "",
        f"- **Generated (UTC):** {report['timestamp_utc']}",
        "- **Analysis Mode:** Static-Only (Artifact NEVER executed)",
        f"- **Filename:** `{art['filename']}`",
        f"- **File Size:** {art['size_bytes']} bytes",
        f"- **Detected Type:** {ft['category']} — {ft['description']}",
        f"- **Magic (hex):** `{ft['magic_hex']}`",
    ]
    if ft.get("file_cli"):
        lines.append(f"- **`file` CLI:** `{ft['file_cli']}`")
    lines.extend(
        [
            f"- **Shannon Entropy:** {art['shannon_entropy']} ({art['entropy_classification']})",
            "",
            "## Cryptographic & Fuzzy Hashes",
            "",
            f"- **SHA-256:** `{hashes['sha256']}`",
            f"- **SHA-1:** `{hashes['sha1']}`",
            f"- **MD5:** `{hashes['md5']}`",
            f"- **ssdeep:** `{ssdeep_info.get('hash') or 'unavailable'}`"
            + (f" ({ssdeep_info['reason']})" if ssdeep_info.get("reason") else ""),
            "",
            "## Heuristic Flags",
            "",
        ]
    )

    if report["heuristic_flags"]:
        for flag in report["heuristic_flags"]:
            lines.append(f"- {flag}")
    else:
        lines.append("- None")

    if bundle.get("is_bundle"):
        lines.extend(
            [
                "",
                f"## Read-Only Quarantine Bundle ({bundle.get('member_count', 0)} member(s))",
                "",
            ]
        )
        for m in bundle.get("members", [])[:30]:
            lines.append(
                f"- `{m['name']}` ({m['uncompressed_size']} B, type={m.get('file_type') or 'n/a'}, "
                f"sha256=`{(m.get('sha256') or 'n/a')[:16]}...`)"
            )

    lines.extend(["", "## Extracted Network Indicators", ""])
    if strings_info["urls"]:
        lines.append("### URLs")
        for url in strings_info["urls"][:50]:
            lines.append(f"- `{url}`")
    else:
        lines.append("- **URLs:** None")

    if strings_info["ips"]:
        lines.append("")
        lines.append("### IPv4 Addresses")
        for ip in strings_info["ips"][:50]:
            lines.append(f"- `{ip}`")
    else:
        lines.append("- **IPv4 Addresses:** None")

    lines.extend(["", "## Suspicious Tokens & API Strings", ""])
    if strings_info["suspicious_indicators"]:
        for item in strings_info["suspicious_indicators"][:30]:
            lines.append(f"- **`{item['token']}`**: `{item['context']}`")
    else:
        lines.append("- None detected")

    lines.extend(["", "## Binary Structure, YARA & CAPA", ""])
    lines.append(
        f"- **Binary Parser ({binary.get('engine') or 'none'}):** "
        f"{'available' if binary.get('available') else 'unavailable'} "
        f"({binary.get('reason') or binary.get('error') or binary.get('format') or 'parsed'})"
    )
    if binary.get("available") and binary.get("sections"):
        lines.append(
            "  - Sections: "
            + ", ".join(f"{s['name']} (H={s['entropy']})" for s in binary["sections"][:16])
        )
    if binary.get("available") and binary.get("imports"):
        lines.append("  - Imports: " + ", ".join(list(binary["imports"].keys())[:15]))

    lines.append(
        f"- **YARA ({yara_info.get('engine') or 'none'}):** {yara_info.get('status')} — "
        f"{len(yara_info.get('matches', []))} match(es)"
        + (f" ({yara_info['reason']})" if yara_info.get("reason") else "")
    )
    for m in yara_info.get("matches", [])[:25]:
        lines.append(f"  - Rule `{m['rule']}` (namespace `{m.get('namespace', '')}`)")

    lines.append(
        f"- **CAPA:** {capa_info.get('status')} — "
        f"{len(capa_info.get('capabilities', []))} capability(ies)"
        + (f" ({capa_info['reason']})" if capa_info.get("reason") else "")
    )
    for c in capa_info.get("capabilities", [])[:25]:
        lines.append(f"  - `{c['name']}` ({c.get('namespace', '')})")

    if report.get("airlock_audit"):
        lines.extend(["", "## Arbiter Air-Lock Audit Log", ""])
        for ev in report["airlock_audit"]:
            reason = f" — {ev['reason']}" if ev.get("reason") else ""
            lines.append(f"- `{ev.get('timestamp_utc', '')}` **`{ev.get('event', '')}`**{reason}")

    if report.get("llm_summary") and report["llm_summary"].get("explanation"):
        lines.extend(
            [
                "",
                "## Local LLM Triage Summary (Read-Only)",
                "",
                report["llm_summary"]["explanation"],
            ]
        )

    safe_strings_block = "\n".join(strings_info["strings"][:40]).replace("```", "` ` `")
    lines.extend(
        [
            "",
            f"## Printable Strings Sample ({len(strings_info['strings'])} of {strings_info['total_unique_count']})",
            "",
            "```text",
            safe_strings_block or "(no printable strings extracted)",
            "```",
            "",
        ]
    )
    return "\n".join(lines)


def save_case_report(
    report: Dict[str, Any],
    cases_dir: Path | str = Path("cases"),
) -> Tuple[Path, Path]:
    """Save report.json and report.md under cases/<case-id>/."""
    case_id = validate_case_id(report["case_id"])
    base_dir = Path(cases_dir).resolve()
    case_dir = (base_dir / case_id).resolve()
    if base_dir not in case_dir.parents:
        raise ValueError("Resolved case directory escapes cases_dir")

    case_dir.mkdir(parents=True, exist_ok=True)
    json_path = case_dir / "report.json"
    md_path = case_dir / "report.md"

    json_path.write_text(json.dumps(report, indent=2, sort_keys=False) + "\n", encoding="utf-8")
    md_path.write_text(render_markdown_report(report), encoding="utf-8")
    return json_path, md_path


def load_case_report(case_id: str, cases_dir: Path | str = Path("cases")) -> Dict[str, Any]:
    """Load a saved case JSON report with strict case_id validation."""
    valid_id = validate_case_id(case_id)
    base_dir = Path(cases_dir).resolve()
    json_path = (base_dir / valid_id / "report.json").resolve()
    if base_dir not in json_path.parents:
        raise ValueError("Resolved case path escapes cases_dir")
    if not json_path.is_file():
        raise FileNotFoundError(f"Case not found: {valid_id}")
    return json.loads(json_path.read_text(encoding="utf-8"))


def list_cases(cases_dir: Path | str = Path("cases")) -> List[Dict[str, Any]]:
    """Return summary metadata for all saved cases sorted newest-first."""
    base_dir = Path(cases_dir)
    if not base_dir.exists():
        return []

    summaries: List[Dict[str, Any]] = []
    for entry in sorted(base_dir.iterdir(), reverse=True):
        if not entry.is_dir() or not CASE_ID_RE.match(entry.name):
            continue
        report_file = entry / "report.json"
        if not report_file.is_file():
            continue
        try:
            data = json.loads(report_file.read_text(encoding="utf-8"))
            art = data.get("artifact", {})
            summaries.append(
                {
                    "case_id": data.get("case_id", entry.name),
                    "timestamp_utc": data.get("timestamp_utc", ""),
                    "filename": art.get("filename", ""),
                    "size_bytes": art.get("size_bytes", 0),
                    "file_type": art.get("file_type", {}).get("category", "Unknown"),
                    "sha256": art.get("hashes", {}).get("sha256", ""),
                    "shannon_entropy": art.get("shannon_entropy", 0.0),
                    "flag_count": len(data.get("heuristic_flags", [])),
                    "yara_count": len(data.get("yara", {}).get("matches", [])),
                    "capa_count": len(data.get("capa", {}).get("capabilities", [])),
                }
            )
        except Exception:
            continue
    return summaries
