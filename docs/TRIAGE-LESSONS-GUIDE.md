# Offline Evidence-Triage Lessons Guide

Kairos Triage Lab includes three benign, deterministic, static-only evidence-triage lessons designed for offline authorized defensive training.

- **No sample execution:** All lesson artifacts are generated strictly as small (< 4 KiB) byte arrays in memory.
- **No network access:** Works fully offline with zero external fetches.
- **No local model required:** Every lesson generates a deterministic offline fallback summary (`Likely Behavior`, `Possible False Positives`, and `Recommended Manual Verification Steps`) without requiring Ollama.
- **Scope boundary:** Static triage supports human analysis and makes no claim of comprehensive malware detection.

## Included Lessons

| Lesson ID | Filename | Core Objective |
|---|---|---|
| `lesson-01-elf-provenance` | `sensor_agent_update.bin` | Verify SHA-256 and ELF64 magic bytes despite a `.bin` extension; document chain of custody. |
| `lesson-02-entropy-false-positive` | `packaged_docs_bundle.dat` | Recognize high Shannon entropy (>= 7.2) in deterministic compressed bytes and avoid overclaiming malware. |
| `lesson-03-untrusted-strings-boundary` | `collector_note.sh` | Handle RFC 5737 test IP `198.51.100.24`, comment-level tokens, and an embedded prompt-injection string strictly as untrusted data. |

## CLI Usage

List lessons (learner view, without instructor notes):

```bash
python3 kairos.py lessons --list
```

Start a lesson and save a repeatable case report (`report.json` + `report.md`):

```bash
python3 kairos.py lessons --start lesson-01-elf-provenance --cases-dir cases
```

View instructor notes, precomputed SHA-256, and grading rubric:

```bash
python3 kairos.py lessons --instructor lesson-01-elf-provenance
```

## Loopback HTTP API

All endpoints run under the existing loopback Host allowlist, Origin check, `X-Kairos-Token` CSRF guard on `POST`, and strict CSP:

- `GET /api/lessons` — learner catalog (omits instructor notes and expected SHA-256).
- `GET /api/lessons/{lesson_id}` — learner details for one lesson.
- `GET /api/lessons/{lesson_id}/instructor` — instructor notes, expected findings, and rubric.
- `POST /api/lessons/{lesson_id}/start` — runs static triage and stores a deterministic case report.
- `POST /api/lessons/{lesson_id}/grade` — scores report completeness (0–100) across five criteria: SHA-256 match, provenance, uncertainty/false positives, safe non-executing verification steps, and disciplined scope wording.

## Known Compatibility Note

When `lief >= 1.0` is installed in the Python environment, `kairos_triage/triage.py` on baseline `main` raises a slice error on LIEF section iterators (`it_sections`) when inspecting minimal synthetic headers without section tables. Lesson 01 still computes repeatable SHA-256 hashes and ELF magic-byte detection cleanly; resolving the LIEF 1.0 iterator conversion is tracked separately for maintainer review.
