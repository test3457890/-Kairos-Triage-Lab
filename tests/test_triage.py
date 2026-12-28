"""Unit tests for static-only triage engine using benign synthetic bytes only."""

from __future__ import annotations

import io
import json
import struct
import sys
from types import SimpleNamespace
import zipfile
from pathlib import Path

import pytest

from kairos_triage.triage import (
    analyze_bytes,
    analyze_file,
    compute_hashes,
    compute_shannon_entropy,
    detect_file_type,
    extract_strings,
    inspect_quarantine_bundle,
    list_cases,
    load_case_report,
    render_markdown_report,
    sanitize_filename,
    save_case_report,
    validate_case_id,
)


def _make_synthetic_pe_header() -> bytes:
    """Build a minimal benign synthetic MZ + PE signature header (non-executable)."""
    buf = bytearray(0x100)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)
    buf[0x80:0x84] = b"PE\x00\x00"
    return bytes(buf)


def _make_synthetic_elf64_header() -> bytes:
    """Build a minimal benign synthetic 64-bit little-endian ELF header."""
    buf = bytearray(64)
    buf[0:4] = b"\x7fELF"
    buf[4] = 2  # 64-bit
    buf[5] = 1  # little-endian
    buf[6] = 1  # ELF version
    struct.pack_into("<HHIQQQIHHHHH", buf, 16, 2, 0x3E, 1, 0x401000, 64, 0, 0, 64, 56, 1, 64, 3)
    return bytes(buf)


def _make_synthetic_macho64_header() -> bytes:
    """Build a minimal benign synthetic 64-bit little-endian Mach-O header."""
    buf = bytearray(32)
    buf[0:4] = b"\xcf\xfa\xed\xfe"  # MH_MAGIC_64 little-endian
    struct.pack_into("<IIIIII", buf, 4, 0x01000007, 3, 2, 4, 256, 0x200085)
    return bytes(buf)


def test_hashes_and_entropy():
    zeros = b"\x00" * 256
    assert compute_shannon_entropy(zeros) == 0.0
    assert compute_shannon_entropy(b"") == 0.0

    uniform = bytes(range(256))
    assert compute_shannon_entropy(uniform) == 8.0

    hashes = compute_hashes(b"kairos-benign-test")
    assert len(hashes["sha256"]) == 64
    assert len(hashes["sha1"]) == 40
    assert len(hashes["md5"]) == 32


def test_detect_synthetic_file_types():
    pe = detect_file_type(_make_synthetic_pe_header(), "sample.exe", use_file_cli=False)
    assert pe["category"] == "PE"

    elf = detect_file_type(_make_synthetic_elf64_header(), "sample.elf", use_file_cli=False)
    assert elf["category"] == "ELF"

    macho = detect_file_type(_make_synthetic_macho64_header(), "sample.macho", use_file_cli=False)
    assert macho["category"] == "Mach-O"

    script = detect_file_type(b"#!/bin/bash\necho hello\n", "hello.sh", use_file_cli=False)
    assert script["category"] == "Script"

    text = detect_file_type(b"Hello Kairos Triage Lab!\n", "notes.txt", use_file_cli=False)
    assert text["category"] == "Text"


def test_elf_and_macho_header_parsing():
    elf_report = analyze_bytes(
        _make_synthetic_elf64_header(),
        filename="benign_elf.bin",
        yara_rules_path=None,
        enable_capa=False,
    )
    assert elf_report["binary_analysis"]["format"] == "ELF"
    assert elf_report["binary_analysis"]["entry_point"] == "0x401000"
    assert "x86-64" in elf_report["binary_analysis"]["machine"]

    macho_report = analyze_bytes(
        _make_synthetic_macho64_header(),
        filename="benign_macho.bin",
        yara_rules_path=None,
        enable_capa=False,
    )
    assert macho_report["binary_analysis"]["format"] == "Mach-O"
    assert macho_report["binary_analysis"]["machine"] == "x86_64"
    assert macho_report["binary_analysis"]["filetype"] == "MH_EXECUTE"


def test_extract_strings_urls_ips_and_tokens():
    benign_payload = (
        b"HeaderText\x00"
        b"Contact https://lab.inetsim.local/beacon and 192.168.56.20\x00"
        b"powershell -EncodedCommand ZQBjAGgAbwA=\x00"
        + "VirtualAllocEx".encode("utf-16le")
    )
    res = extract_strings(benign_payload)
    assert "https://lab.inetsim.local/beacon" in res["urls"]
    assert "192.168.56.20" in res["ips"]
    tokens = {item["token"] for item in res["suspicious_indicators"]}
    assert "powershell" in tokens
    assert "VirtualAllocEx" in tokens


def test_read_only_quarantine_bundle_inspection():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("manifest.json", json.dumps({"source": "PC-Security-Toolkit", "quarantined": True}))
        zf.writestr("sample/benign_note.txt", "benign synthetic quarantined text")

    bundle = inspect_quarantine_bundle(buf.getvalue(), "quarantine_bundle.zip")
    assert bundle["is_bundle"] is True
    assert bundle["member_count"] == 2
    assert bundle["manifest"]["source"] == "PC-Security-Toolkit"
    member_names = {m["name"] for m in bundle["members"]}
    assert "sample/benign_note.txt" in member_names


def test_case_persistence_and_traversal_protection(tmp_path: Path):
    sample_file = tmp_path / "benign.ps1"
    sample_file.write_text("# Benign synthetic script\nWrite-Host 'https://192.168.56.20/test'\n", encoding="utf-8")

    report = analyze_file(sample_file, yara_rules_path=None, enable_capa=False, case_id="case_001")
    cases_dir = tmp_path / "cases"
    json_path, md_path = save_case_report(report, cases_dir=cases_dir)

    assert json_path.is_file()
    assert md_path.is_file()
    assert "# Kairos Triage Report" in render_markdown_report(report)

    loaded = load_case_report("case_001", cases_dir=cases_dir)
    assert loaded["case_id"] == "case_001"
    assert loaded["artifact"]["filename"] == "benign.ps1"

    listed = list_cases(cases_dir=cases_dir)
    assert len(listed) == 1
    assert listed[0]["case_id"] == "case_001"

    assert sanitize_filename("../../evil/file name?.exe") == "file_name_.exe"
    with pytest.raises(ValueError):
        validate_case_id("../escape")
    with pytest.raises(ValueError):
        load_case_report("../escape", cases_dir=cases_dir)


def test_lief_iterators_and_header_fields(monkeypatch):
    from kairos_triage.triage import analyze_binary_optional

    # LIEF 1.x iterators implement iteration, not slice indexing.
    section = SimpleNamespace(name=".test", content=b"benign", size=6, entropy=1.0)
    binary = SimpleNamespace(sections=iter([section]), libraries=iter(["lib-example"]),
                             imported_functions=iter([]), exported_functions=iter([]), entrypoint=0x401000)
    monkeypatch.setitem(sys.modules, "lief", SimpleNamespace(parse=lambda data: binary))
    result = analyze_binary_optional(_make_synthetic_elf64_header(), "ELF")
    assert result["engine"] == "lief"
    assert result["machine"].startswith("x86-64")
    assert result["entry_point"] == "0x401000"
    assert result["sections"][0]["name"] == ".test"
