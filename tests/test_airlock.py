"""Unit tests for the opt-in, one-shot Arbiter Air-Lock receiver (benign synthetic payloads only)."""

from __future__ import annotations

import base64
import hashlib
from pathlib import Path
from typing import Any, Dict

import pytest
from fastapi.testclient import TestClient

from kairos_triage.airlock import (
    DEFAULT_AIRLOCK_CONFIG,
    AirLockAuthError,
    AirLockConfig,
    AirLockDisabledError,
    AirLockGateClosedError,
    AirLockIntegrityError,
    AirLockSession,
    AirLockSizeError,
    compute_airlock_signature,
)
from kairos_triage.server import create_app


SENDER_ID = "arbiter-win-01"
SHARED_SECRET = "synthetic-test-shared-secret-key"


def _make_signed_payload(
    raw_bytes: bytes,
    *,
    filename: str = "benign_sample.bin",
    sender_id: str = SENDER_ID,
    secret: str = SHARED_SECRET,
    quarantined: bool = True,
    override_sha256: str | None = None,
    override_size: int | None = None,
    override_sig: str | None = None,
    as_b64: bool = False,
) -> Dict[str, Any]:
    sha = override_sha256 or hashlib.sha256(raw_bytes).hexdigest()
    size = override_size if override_size is not None else len(raw_bytes)
    sig = override_sig or compute_airlock_signature(
        sender_id=sender_id,
        filename=filename,
        sha256=sha,
        size_bytes=size,
        quarantined=quarantined,
        shared_secret=secret,
    )
    payload: Dict[str, Any] = {
        "sender_id": sender_id,
        "signature": sig,
        "filename": filename,
        "sha256": sha,
        "size_bytes": size,
        "quarantined": quarantined,
    }
    if as_b64:
        payload["payload_b64"] = base64.b64encode(raw_bytes).decode("ascii")
    else:
        payload["data"] = raw_bytes
    return payload


def _enabled_config(tmp_path: Path, max_bytes: int = 26_214_400) -> AirLockConfig:
    return AirLockConfig.from_dict(
        {
            "airlock_receiver": {
                "enabled": True,
                "allowed_senders": [{"sender_id": SENDER_ID, "shared_secret": SHARED_SECRET}],
                "max_bytes": max_bytes,
                "quarantine_dir": str(tmp_path / "quarantine"),
            }
        }
    )


def test_default_airlock_config_is_disabled():
    cfg = AirLockConfig.from_dict(None)
    assert cfg.enabled is False
    assert cfg.allowed_senders == []
    assert cfg.max_bytes == 26_214_400
    assert cfg.quarantine_dir == "./quarantine"
    assert DEFAULT_AIRLOCK_CONFIG["enabled"] is False


def test_disabled_airlock_fails_closed(tmp_path: Path):
    cfg = AirLockConfig.from_dict({"quarantine_dir": str(tmp_path / "quarantine")})
    session = AirLockSession(cfg, cases_dir=tmp_path / "cases", rules_dir=None, enable_capa=False)
    payload = _make_signed_payload(b"benign synthetic artifact")

    with pytest.raises(AirLockDisabledError):
        session.receive(payload)
    assert session.gate_closed is True
    assert not (tmp_path / "quarantine").exists()


def test_valid_one_shot_delivery_triage_and_immediate_gate_closure(tmp_path: Path):
    cfg = _enabled_config(tmp_path)
    session = AirLockSession(cfg, cases_dir=tmp_path / "cases", rules_dir=None, enable_capa=False)
    raw = b"#!/bin/sh\necho 'benign airlock synthetic payload http://192.168.56.20/ok'\n"
    payload = _make_signed_payload(raw, filename="suspicious_script.sh")

    ack = session.receive(payload)

    assert ack["status"] == "ack"
    assert ack["sha256"] == hashlib.sha256(raw).hexdigest()
    assert ack["gate_closed"] is True
    assert session.gate_closed is True
    assert ack["audit_events"] == ["airlock_opened", "airlock_delivered", "airlock_gate_closed"]

    q_path = Path(ack["quarantine_path"])
    assert q_path.is_file()
    assert q_path.name.endswith(".quarantine")
    assert q_path.read_bytes() == raw

    # Static triage report + case audit log saved cleanly
    assert Path(ack["report_json"]).is_file()
    assert Path(ack["report_md"]).is_file()
    assert Path(ack["audit_log_path"]).is_file()
    md_text = Path(ack["report_md"]).read_text(encoding="utf-8")
    assert "Arbiter Air-Lock Audit Log" in md_text
    assert "airlock_delivered" in md_text

    # Any second frame on the same session MUST be refused immediately
    second_payload = _make_signed_payload(b"second benign payload", filename="second.bin")
    with pytest.raises(AirLockGateClosedError):
        session.receive(second_payload)


def test_hash_mismatch_rejects_deletes_partial_and_closes_gate(tmp_path: Path):
    cfg = _enabled_config(tmp_path)
    session = AirLockSession(cfg, cases_dir=tmp_path / "cases", rules_dir=None, enable_capa=False)
    raw = b"benign synthetic content"
    wrong_sha = "0" * 64
    payload = _make_signed_payload(raw, override_sha256=wrong_sha)

    with pytest.raises(AirLockIntegrityError, match="SHA-256 mismatch"):
        session.receive(payload)

    assert session.gate_closed is True
    assert [e["event"] for e in session.audit_log] == [
        "airlock_opened",
        "airlock_rejected",
        "airlock_gate_closed",
    ]
    q_dir = tmp_path / "quarantine"
    assert not q_dir.exists() or list(q_dir.iterdir()) == []

    # Subsequent valid payload still refused because gate closed
    with pytest.raises(AirLockGateClosedError):
        session.receive(_make_signed_payload(raw))


def test_size_limit_exceeded_fails_closed(tmp_path: Path):
    cfg = _enabled_config(tmp_path, max_bytes=32)
    session = AirLockSession(cfg, cases_dir=tmp_path / "cases", rules_dir=None, enable_capa=False)
    payload = _make_signed_payload(b"A" * 64)

    with pytest.raises(AirLockSizeError):
        session.receive(payload)

    assert session.gate_closed is True
    assert "airlock_rejected" in [e["event"] for e in session.audit_log]
    with pytest.raises(AirLockGateClosedError):
        session.receive(_make_signed_payload(b"small"))


def test_unauthorized_sender_and_bad_signature_fail_closed(tmp_path: Path):
    cfg = _enabled_config(tmp_path)

    # Unauthorized sender
    s1 = AirLockSession(cfg, cases_dir=tmp_path / "cases", rules_dir=None, enable_capa=False)
    with pytest.raises(AirLockAuthError, match="Unauthorized"):
        s1.receive(_make_signed_payload(b"benign", sender_id="rogue-host"))
    assert s1.gate_closed is True

    # Bad signature for authorized sender
    s2 = AirLockSession(cfg, cases_dir=tmp_path / "cases", rules_dir=None, enable_capa=False)
    with pytest.raises(AirLockAuthError, match="signature"):
        s2.receive(_make_signed_payload(b"benign", override_sig="deadbeef" * 8))
    assert s2.gate_closed is True

    # quarantined=False rejected
    s3 = AirLockSession(cfg, cases_dir=tmp_path / "cases", rules_dir=None, enable_capa=False)
    with pytest.raises(AirLockIntegrityError, match="quarantined=true"):
        s3.receive(_make_signed_payload(b"benign", quarantined=False))
    assert s3.gate_closed is True


def test_fastapi_airlock_endpoint_disabled_by_default_and_one_shot_when_enabled(tmp_path: Path):
    # 1. Default app has airlock disabled
    default_app = create_app(cases_dir=tmp_path / "cases_default")
    default_client = TestClient(default_app)
    raw = b"benign http airlock test"
    payload = _make_signed_payload(raw, filename="bundle.zip", as_b64=True)

    res_disabled = default_client.post("/api/airlock/deliver", json=payload)
    assert res_disabled.status_code == 403

    # 2. Opt-in enabled app accepts exactly one signed delivery, then returns 410 Gone
    enabled_app = create_app(
        cases_dir=tmp_path / "cases_enabled",
        airlock_config=_enabled_config(tmp_path),
    )
    client = TestClient(enabled_app)

    res_ok = client.post("/api/airlock/deliver", json=payload)
    assert res_ok.status_code == 200
    body = res_ok.json()
    assert body["status"] == "ack"
    assert body["sha256"] == hashlib.sha256(raw).hexdigest()
    assert body["gate_closed"] is True
    assert body["quarantine_path"].endswith(".quarantine")
    assert body["audit_events"] == ["airlock_opened", "airlock_delivered", "airlock_gate_closed"]

    # Immediate second delivery on the same server session must be rejected (410 Gone)
    res_second = client.post("/api/airlock/deliver", json=payload)
    assert res_second.status_code == 410
