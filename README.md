# Kairos Triage Lab

Standalone, offline-first static malware and artifact triage workbench for Kali Linux, designed to pair cleanly with **PC-Security-Toolkit** quarantine bundles.

## Core Safety & Architecture Rules

1. **Air-Gapped / Offline-First:** Assumes zero internet access. Never phones home, never loads external CDN fonts/scripts (enforced by strict CSP), and never downloads executables at runtime.
2. **Never Executes Samples:** Submitted files, read-only mount paths, and quarantine `.zip` bundles are inspected strictly as raw bytes in memory.
3. **Static-First Triage Pipeline (Python 3 + FastAPI Loopback Server):**
   - Computes **SHA-256 / SHA-1 / MD5**, **ssdeep** fuzzy hash (Python library or `ssdeep` CLI), **file type** (magic bytes + `file` CLI), and **Shannon entropy**.
   - Parses **PE / ELF / Mach-O** headers, sections, and imports (`pefile` / `lief`, with built-in pure-Python ELF/Mach-O header fallbacks).
   - Runs local **YARA** rules (`yara-python` or `yara` CLI) using `./rules/` and **Mandiant CAPA** (MITRE ATT&CK capability mapping) if installed.
   - Extracts filtered printable ASCII/UTF-16LE strings, URLs, IPv4s, and suspicious API/command tokens.
   - Saves every case report cleanly as **JSON + Markdown** under `./cases/<case-id>/`.
4. **Hijack-Proof Local LLM Explainer (Ollama on `127.0.0.1:11434`):**
   - Strictly read-only, **ZERO tools, ZERO shell execution, ZERO file writes**.
   - Passes only sanitized, truncated static metadata inside explicit untrusted-data delimiters (`<<<BEGIN_UNTRUSTED_STATIC_ARTIFACT_DATA>>>` ... `<<<END_UNTRUSTED_STATIC_ARTIFACT_DATA>>>`) so adversarial strings inside a binary cannot hijack prompt instructions.
   - Outputs a plain-English summary covering **Likely Behavior**, **Possible False Positives**, and **Recommended Manual Verification Steps** (with a deterministic offline fallback when Ollama is not running).
5. **Graphite Dark UI (Matching PC-Security-Toolkit):**
   - `#232427` background, `#2c2d30` cards, `#7fb2e5` accent, `#386ba1` primary action, shield SVG favicon, and 6 clean tabs: **Intake**, **Static Triage**, **YARA & CAPA**, **Strings & Imports**, **Local LLM Summary**, and **Case Export**.

---

## Quickstart (Kali Linux)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Optional Kali system tools for full coverage:
sudo apt install -y file ssdeep yara

# Launch loopback-only server on http://127.0.0.1:8787
./start-kairos.sh
```

Or run directly with Python:

```bash
python3 run.py --host 127.0.0.1 --port 8787
```

> **Note:** `run.py` refuses to bind to non-loopback interfaces by design.

---

## Air-Gapped VM Setup

See [docs/AIRGAP-VM-SETUP.md](docs/AIRGAP-VM-SETUP.md) for full instructions on:
- VM network isolation (Host-Only / Internal network, zero egress verification)
- INetSim setup for isolated lab service simulation
- Golden snapshot workflow
- Read-only sample transfer from Windows (`PC-Security-Toolkit`)

---

## Running Unit Tests

All unit tests use **benign synthetic test data only** (no real malware exists anywhere in this repository):

```bash
pytest -v
```

---

## Offline Triage Lessons

Benign, deterministic, static-only evidence-triage lessons are available via CLI and loopback API without requiring Ollama or network access. See [docs/TRIAGE-LESSONS-GUIDE.md](docs/TRIAGE-LESSONS-GUIDE.md).

