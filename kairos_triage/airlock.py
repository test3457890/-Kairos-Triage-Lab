"""Opt-in, one-shot Arbiter Air-Lock receiver for Kairos Triage Lab.

Security invariants:
- OFF by default (`enabled: False`).
- Strictly one-shot: the instant a SHA-256 ACK is sent — or on ANY validation
  failure (hash mismatch, size limit, unauthorized sender, invalid signature,
  quarantined != True) — the gate closes permanently (`gate_closed = True`),
  any partial file is deleted, and all further frames on the session are refused.
- Always saves with a `.quarantine` suffix and 0o600 non-executable permissions.
  Never auto-extracts or executes delivered artifacts.
- Logs `airlock_opened`, `airlock_delivered` / `airlock_rejected`, and
  `airlock_gate_closed` to the audit log before handing the `.quarantine` file
  to the static-only triage pipeline.
"""

from __future__ import annotations

import base64
import datetime as _dt
import hashlib
import hmac
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Union

from kairos_triage.triage import (
    DEFAULT_RULES_DIR,
    analyze_file,
    sanitize_filename,
    save_case_report,
)

DEFAULT_AIRLOCK_MAX_BYTES = 26_214_400  # 25 MiB
DEFAULT_AIRLOCK_QUARANTINE_DIR = "./quarantine"
SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")

DEFAULT_AIRLOCK_CONFIG: Dict[str, Any] = {
    "enabled": False,
    "allowed_senders": [],
    "max_bytes": DEFAULT_AIRLOCK_MAX_BYTES,
    "quarantine_dir": DEFAULT_AIRLOCK_QUARANTINE_DIR,
}


class AirLockError(Exception):
    """Base error for Arbiter Air-Lock rejection."""

    status_code: int = 400


class AirLockDisabledError(AirLockError):
    status_code = 403


class AirLockGateClosedError(AirLockError):
    status_code = 410


class AirLockAuthError(AirLockError):
    status_code = 403


class AirLockSizeError(AirLockError):
    status_code = 413


class AirLockIntegrityError(AirLockError):
    status_code = 400


@dataclass(frozen=True)
class AirLockConfig:
    """Configuration for the opt-in Arbiter Air-Lock receiver (off by default)."""

    enabled: bool = False
    allowed_senders: List[Union[str, Dict[str, str]]] = field(default_factory=list)
    max_bytes: int = DEFAULT_AIRLOCK_MAX_BYTES
    quarantine_dir: str = DEFAULT_AIRLOCK_QUARANTINE_DIR

    @classmethod
    def from_dict(cls, raw: Optional[Mapping[str, Any]] = None) -> "AirLockConfig":
        data = dict(DEFAULT_AIRLOCK_CONFIG)
        if raw:
            if "airlock_receiver" in raw and isinstance(raw["airlock_receiver"], Mapping):
                data.update(raw["airlock_receiver"])
            else:
                data.update(raw)
        max_bytes = int(data.get("max_bytes", DEFAULT_AIRLOCK_MAX_BYTES))
        if max_bytes <= 0:
            raise ValueError("airlock_receiver.max_bytes must be positive")
        return cls(
            enabled=bool(data.get("enabled", False)),
            allowed_senders=list(data.get("allowed_senders", [])),
            max_bytes=max_bytes,
            quarantine_dir=str(data.get("quarantine_dir", DEFAULT_AIRLOCK_QUARANTINE_DIR)),
        )

    def to_public_dict(self) -> Dict[str, Any]:
        """Serialize non-secret config metadata for health/status reporting."""
        return {
            "enabled": self.enabled,
            "allowed_sender_count": len(self.allowed_senders),
            "max_bytes": self.max_bytes,
            "quarantine_dir": self.quarantine_dir,
        }

    def get_sender_secret(self, sender_id: str) -> Optional[str]:
        """Resolve the pre-shared signing secret for an authorized sender_id.

        Supports `allowed_senders` entries as either:
        - `{"sender_id": "arbiter-win-01", "shared_secret": "..."}`
        - `"arbiter-win-01:<shared_secret>"`
        """
        if not sender_id or not isinstance(sender_id, str):
            return None
        for entry in self.allowed_senders:
            if isinstance(entry, dict):
                if entry.get("sender_id") == sender_id and entry.get("shared_secret"):
                    return str(entry["shared_secret"])
            elif isinstance(entry, str) and ":" in entry:
                sid, secret = entry.split(":", 1)
                if sid == sender_id and secret:
                    return secret
        return None


def compute_airlock_signature(
    *,
    sender_id: str,
    filename: str,
    sha256: str,
    size_bytes: int,
    quarantined: bool,
    shared_secret: str,
) -> str:
    """Compute canonical HMAC-SHA256 signature for an Arbiter Air-Lock payload."""
    canonical = json.dumps(
        {
            "sender_id": sender_id,
            "filename": filename,
            "sha256": sha256.lower(),
            "size_bytes": int(size_bytes),
            "quarantined": bool(quarantined),
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hmac.new(shared_secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest()


class AirLockSession:
    """One-shot, fail-closed Arbiter Air-Lock receiver session."""

    def __init__(
        self,
        config: AirLockConfig,
        *,
        cases_dir: Path | str = Path("cases"),
        rules_dir: Optional[Path | str] = DEFAULT_RULES_DIR,
        enable_capa: bool = True,
    ) -> None:
        self.config = config
        self.cases_dir = Path(cases_dir).resolve()
        self.rules_dir = Path(rules_dir).resolve() if rules_dir is not None else None
        self.enable_capa = enable_capa
        self.quarantine_dir = Path(config.quarantine_dir).resolve()
        self.gate_closed: bool = False
        self.audit_log: List[Dict[str, Any]] = []
        self._opened: bool = False

    def _record_event(self, event: str, **details: Any) -> Dict[str, Any]:
        entry: Dict[str, Any] = {
            "timestamp_utc": _dt.datetime.now(_dt.timezone.utc).isoformat(),
            "event": event,
        }
        entry.update(details)
        self.audit_log.append(entry)
        return entry

    def _close_gate(self, reason: str) -> None:
        if not self.gate_closed:
            self.gate_closed = True
            self._record_event("airlock_gate_closed", reason=reason)

    def _persist_audit_jsonl(self, target_dir: Path, filename: str = "airlock_audit.jsonl") -> Path:
        target_dir.mkdir(parents=True, exist_ok=True)
        audit_path = target_dir / filename
        with audit_path.open("a", encoding="utf-8") as f:
            for entry in self.audit_log:
                f.write(json.dumps(entry, sort_keys=False) + "\n")
        return audit_path

    def open(self) -> None:
        """Open the one-shot air-lock gate (fails closed if disabled or already closed)."""
        if not self.config.enabled:
            self._record_event("airlock_rejected", reason="airlock_receiver is disabled")
            self._close_gate("disabled")
            raise AirLockDisabledError("Arbiter Air-Lock receiver is disabled (opt-in only)")
        if self.gate_closed:
            raise AirLockGateClosedError("Air-Lock gate is permanently closed for this session")
        if not self._opened:
            self._opened = True
            self._record_event(
                "airlock_opened",
                max_bytes=self.config.max_bytes,
                quarantine_dir=str(self.quarantine_dir),
            )

    def receive(self, payload: Mapping[str, Any]) -> Dict[str, Any]:
        """Accept exactly ONE signed Arbiter Air-Lock artifact payload, then close the gate.

        Payload fields:
        - sender_id: str (authorized sender in config.allowed_senders)
        - signature: str (HMAC-SHA256 hex digest)
        - filename: str
        - sha256: str (64-char hex digest)
        - size_bytes: int
        - quarantined: bool (must be True)
        - data: bytes OR payload_b64: str
        """
        if self.gate_closed:
            raise AirLockGateClosedError("Air-Lock gate is closed; refusing further frames")

        if not self.config.enabled:
            self._record_event("airlock_rejected", reason="airlock_receiver is disabled")
            self._close_gate("disabled")
            raise AirLockDisabledError("Arbiter Air-Lock receiver is disabled (opt-in only)")

        if not self._opened:
            self.open()

        partial_path: Optional[Path] = None
        sender_id = str(payload.get("sender_id", "") or "")
        raw_filename = str(payload.get("filename", "") or "")

        try:
            # 1. Authenticate sender & HMAC signature
            secret = self.config.get_sender_secret(sender_id)
            if not secret:
                raise AirLockAuthError(f"Unauthorized Air-Lock sender: {sender_id!r}")

            declared_sha256 = str(payload.get("sha256", "") or "").lower()
            if not SHA256_HEX_RE.match(declared_sha256):
                raise AirLockIntegrityError("Invalid sha256 format in Air-Lock payload")

            quarantined_flag = payload.get("quarantined")
            if quarantined_flag is not True:
                raise AirLockIntegrityError("Air-Lock payload must assert quarantined=true")

            try:
                declared_size = int(payload.get("size_bytes", -1))
            except (TypeError, ValueError) as exc:
                raise AirLockIntegrityError("Invalid size_bytes in Air-Lock payload") from exc

            if declared_size <= 0 or declared_size > self.config.max_bytes:
                raise AirLockSizeError(
                    f"Declared size ({declared_size} bytes) exceeds Air-Lock limit ({self.config.max_bytes} bytes)"
                )

            provided_sig = str(payload.get("signature", "") or "").lower()
            expected_sig = compute_airlock_signature(
                sender_id=sender_id,
                filename=raw_filename,
                sha256=declared_sha256,
                size_bytes=declared_size,
                quarantined=True,
                shared_secret=secret,
            )
            if not provided_sig or not hmac.compare_digest(provided_sig, expected_sig):
                raise AirLockAuthError("Invalid Air-Lock HMAC signature")

            # 2. Decode raw bytes and verify actual byte count + SHA-256 BEFORE writing
            if "data" in payload and isinstance(payload["data"], (bytes, bytearray)):
                raw_bytes = bytes(payload["data"])
            elif "payload_b64" in payload and isinstance(payload["payload_b64"], str):
                # Quick upper-bound check before base64 decoding to prevent memory spikes
                max_b64_len = ((self.config.max_bytes + 2) // 3) * 4 + 64
                if len(payload["payload_b64"]) > max_b64_len:
                    raise AirLockSizeError(
                        f"Encoded payload exceeds Air-Lock limit ({self.config.max_bytes} bytes)"
                    )
                try:
                    raw_bytes = base64.b64decode(payload["payload_b64"], validate=True)
                except Exception as exc:
                    raise AirLockIntegrityError(f"Invalid base64 payload: {exc}") from exc
            else:
                raise AirLockIntegrityError("Air-Lock payload missing binary data or payload_b64")

            if len(raw_bytes) > self.config.max_bytes:
                raise AirLockSizeError(
                    f"Actual payload size ({len(raw_bytes)} bytes) exceeds Air-Lock limit ({self.config.max_bytes} bytes)"
                )
            if len(raw_bytes) != declared_size:
                raise AirLockIntegrityError(
                    f"Declared size ({declared_size}) does not match actual payload size ({len(raw_bytes)})"
                )

            actual_sha256 = hashlib.sha256(raw_bytes).hexdigest().lower()
            if not hmac.compare_digest(actual_sha256, declared_sha256):
                raise AirLockIntegrityError(
                    f"SHA-256 mismatch: declared {declared_sha256}, actual {actual_sha256}"
                )

            # 3. Write non-executable .quarantine file atomically
            self.quarantine_dir.mkdir(parents=True, exist_ok=True)
            safe_base = sanitize_filename(raw_filename)
            if not safe_base.endswith(".quarantine"):
                quarantine_name = f"{actual_sha256[:12]}_{safe_base}.quarantine"
            else:
                quarantine_name = f"{actual_sha256[:12]}_{safe_base}"

            partial_path = (self.quarantine_dir / f".{quarantine_name}.part").resolve()
            final_path = (self.quarantine_dir / quarantine_name).resolve()
            if self.quarantine_dir not in final_path.parents or self.quarantine_dir not in partial_path.parents:
                raise AirLockIntegrityError("Resolved quarantine path escaped quarantine_dir")

            partial_path.write_bytes(raw_bytes)
            try:
                os.chmod(partial_path, 0o600)
            except OSError:
                pass
            os.replace(partial_path, final_path)
            partial_path = None  # Successfully promoted to final_path

            # 4. Log delivery and IMMEDIATELY close the gate upon ACK
            self._record_event(
                "airlock_delivered",
                sender_id=sender_id,
                filename=safe_base,
                quarantine_path=str(final_path),
                sha256=actual_sha256,
                size_bytes=len(raw_bytes),
            )
            self._close_gate("sha256_ack_sent")

            # 5. Hand the .quarantine file path to the static-only triage pipeline
            report = analyze_file(
                final_path,
                yara_rules_path=self.rules_dir,
                enable_capa=self.enable_capa,
                allowed_roots=[self.quarantine_dir],
            )
            report["airlock_audit"] = list(self.audit_log)
            json_path, md_path = save_case_report(report, cases_dir=self.cases_dir)
            audit_path = self._persist_audit_jsonl(json_path.parent)

            return {
                "status": "ack",
                "sha256": actual_sha256,
                "size_bytes": len(raw_bytes),
                "quarantine_path": str(final_path),
                "gate_closed": self.gate_closed,
                "case_id": report["case_id"],
                "report_json": str(json_path),
                "report_md": str(md_path),
                "audit_log_path": str(audit_path),
                "audit_events": [e["event"] for e in self.audit_log],
                "report": report,
            }

        except Exception as exc:
            # Delete any partial file on error
            if partial_path is not None and partial_path.exists():
                try:
                    partial_path.unlink()
                except OSError:
                    pass
            self._record_event(
                "airlock_rejected",
                sender_id=sender_id,
                filename=sanitize_filename(raw_filename) if raw_filename else "",
                reason=str(exc),
            )
            self._close_gate(f"rejected:{type(exc).__name__}")
            self._persist_audit_jsonl(self.cases_dir, filename="airlock_rejected_audit.jsonl")
            raise
