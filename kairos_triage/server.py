"""FastAPI local loopback server for Kairos Triage Lab.

Security & offline-first invariants:
- Binds strictly to loopback (127.0.0.1 / localhost / ::1).
- Blocks DNS rebinding (Host header allowlist) and cross-origin CSRF (Origin + X-Kairos-Token).
- Never executes, imports, or invokes submitted artifacts.
- Zero external network calls (strict CSP blocks any remote scripts/fonts/assets).
"""

from __future__ import annotations

import argparse
import hmac
import json
import secrets
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Union

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field

from kairos_triage import __version__
from kairos_triage.airlock import (
    AirLockConfig,
    AirLockError,
    AirLockSession,
)
from kairos_triage.lessons import (
    SCOPE_DISCLAIMER,
    get_lesson,
    grade_lesson_submission,
    list_lessons,
    start_lesson_case,
)
from kairos_triage.llm_explainer import (
    ALLOWED_LOOPBACK_HOSTS,
    DEFAULT_OLLAMA_BASE,
    DEFAULT_OLLAMA_MODEL,
    explain_report,
    list_local_ollama_models,
    validate_loopback_url,
)
from kairos_triage.triage import (
    DEFAULT_MAX_FILE_SIZE,
    DEFAULT_RULES_DIR,
    REPO_ROOT,
    analyze_bytes,
    analyze_file,
    get_tool_status,
    list_cases,
    load_case_report,
    render_markdown_report,
    save_case_report,
    validate_case_id,
)

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8787
STATIC_DIR = Path(__file__).resolve().parent / "static"
INDEX_HTML = STATIC_DIR / "index.html"
ALLOWED_HOST_HEADER_NAMES = ALLOWED_LOOPBACK_HOSTS | {"testserver"}


class PathIntakeRequest(BaseModel):
    path: str = Field(..., min_length=1, max_length=1024)
    enable_capa: bool = True


class ExplainRequest(BaseModel):
    model: str = Field(default=DEFAULT_OLLAMA_MODEL, min_length=1, max_length=128)


class LessonGradeRequest(BaseModel):
    sha256: str = Field(default="", max_length=128)
    provenance_notes: str = Field(default="", max_length=2000)
    uncertainty_notes: str = Field(default="", max_length=2000)
    verification_steps: str = Field(default="", max_length=2000)
    summary_conclusion: str = Field(default="", max_length=2000)


class AirLockDeliverRequest(BaseModel):
    sender_id: str = Field(..., min_length=1, max_length=128)
    signature: str = Field(..., min_length=1, max_length=128)
    filename: str = Field(..., min_length=1, max_length=256)
    sha256: str = Field(..., min_length=64, max_length=64)
    size_bytes: int = Field(..., ge=1)
    quarantined: bool
    payload_b64: str = Field(..., min_length=1)


def _extract_host_without_port(host_header: str) -> str:
    raw = (host_header or "").strip().lower()
    if not raw:
        return ""
    if raw.startswith("["):
        end = raw.find("]")
        return raw[1:end] if end != -1 else raw
    return raw.split(":", 1)[0]


def create_app(
    *,
    cases_dir: Path | str = REPO_ROOT / "cases",
    rules_dir: Path | str = DEFAULT_RULES_DIR,
    ollama_base: str = DEFAULT_OLLAMA_BASE,
    allowed_intake_roots: Optional[List[Path | str]] = None,
    require_csrf: bool = True,
    airlock_config: Optional[Union[AirLockConfig, Mapping[str, Any]]] = None,
) -> FastAPI:
    """Create the offline-first Kairos Triage Lab FastAPI application."""
    validated_ollama_base = validate_loopback_url(ollama_base).rstrip("/")
    cases_path = Path(cases_dir).resolve()
    rules_path = Path(rules_dir).resolve()
    ollama_generate_url = validated_ollama_base + "/api/generate"
    csrf_token = secrets.token_hex(24)

    resolved_airlock_cfg = (
        airlock_config
        if isinstance(airlock_config, AirLockConfig)
        else AirLockConfig.from_dict(airlock_config)
    )
    airlock_session = AirLockSession(
        resolved_airlock_cfg,
        cases_dir=cases_path,
        rules_dir=rules_path,
        enable_capa=True,
    )
    if resolved_airlock_cfg.enabled:
        airlock_session.open()

    app = FastAPI(
        title="Kairos Triage Lab",
        version=__version__,
        description="Standalone, offline-first static malware and artifact triage workbench.",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.csrf_token = csrf_token
    app.state.airlock_session = airlock_session

    @app.middleware("http")
    async def security_guard_middleware(request: Request, call_next):
        # 1. DNS Rebinding protection: enforce loopback Host header
        host_name = _extract_host_without_port(request.headers.get("host", ""))
        if host_name and host_name not in ALLOWED_HOST_HEADER_NAMES:
            return JSONResponse(
                status_code=403,
                content={"detail": f"Refused non-loopback Host header: {host_name!r}"},
            )

        # 2. CSRF & Cross-Origin protection on state-changing requests
        if request.method not in {"GET", "HEAD", "OPTIONS"}:
            origin = request.headers.get("origin")
            if origin:
                parsed_origin = urllib.parse.urlparse(origin)
                origin_host = (parsed_origin.hostname or "").lower()
                if origin_host not in ALLOWED_HOST_HEADER_NAMES:
                    return JSONResponse(
                        status_code=403,
                        content={"detail": f"Refused cross-origin request from {origin!r}"},
                    )
            if require_csrf and request.url.path != "/api/airlock/deliver":
                supplied = request.headers.get("x-kairos-token", "")
                if not supplied or not hmac.compare_digest(supplied, csrf_token):
                    return JSONResponse(
                        status_code=403,
                        content={"detail": "Missing or invalid X-Kairos-Token CSRF header"},
                    )

        response = await call_next(request)
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline'; "
            "style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; "
            "connect-src 'self'; "
            "object-src 'none'; "
            "base-uri 'self'; "
            "frame-ancestors 'none'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/", response_class=HTMLResponse)
    def serve_ui() -> HTMLResponse:
        if not INDEX_HTML.is_file():
            raise HTTPException(status_code=500, detail="UI index.html not found")
        html = INDEX_HTML.read_text(encoding="utf-8").replace("%%KAIROS-TOKEN%%", csrf_token)
        return HTMLResponse(html)

    @app.get("/api/health")
    def health() -> Dict[str, Any]:
        return {
            "status": "ok",
            "version": __version__,
            "offline_first": True,
            "static_only": True,
            "cases_dir": str(cases_path),
            "tools": get_tool_status(rules_path),
            "ollama": list_local_ollama_models(validated_ollama_base),
            "airlock_receiver": {
                **resolved_airlock_cfg.to_public_dict(),
                "gate_closed": airlock_session.gate_closed,
            },
        }

    @app.post("/api/airlock/deliver")
    def api_airlock_deliver(req: AirLockDeliverRequest) -> Dict[str, Any]:
        """Opt-in, one-shot Arbiter Air-Lock delivery endpoint (disabled by default)."""
        try:
            res = airlock_session.receive(req.model_dump())
            return {
                "status": res["status"],
                "sha256": res["sha256"],
                "size_bytes": res["size_bytes"],
                "quarantine_path": res["quarantine_path"],
                "gate_closed": res["gate_closed"],
                "case_id": res["case_id"],
                "audit_events": res["audit_events"],
            }
        except AirLockError as exc:
            raise HTTPException(
                status_code=exc.status_code,
                detail={"error": str(exc), "gate_closed": airlock_session.gate_closed},
            ) from exc

    @app.get("/api/ollama/models")
    def ollama_models() -> Dict[str, Any]:
        return list_local_ollama_models(validated_ollama_base)

    @app.post("/api/triage/upload")
    async def triage_upload(
        file: UploadFile = File(...),
        enable_capa: bool = Form(True),
    ) -> Dict[str, Any]:
        data = await file.read(DEFAULT_MAX_FILE_SIZE + 1)
        if len(data) > DEFAULT_MAX_FILE_SIZE:
            raise HTTPException(
                status_code=413,
                detail=f"Artifact exceeds maximum size limit of {DEFAULT_MAX_FILE_SIZE} bytes",
            )
        if not data:
            raise HTTPException(status_code=400, detail="Uploaded artifact is empty")

        try:
            report = analyze_bytes(
                data,
                filename=file.filename or "artifact.bin",
                yara_rules_path=rules_path,
                enable_capa=enable_capa,
            )
            save_case_report(report, cases_dir=cases_path)
            return report
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/triage/path")
    def triage_local_path(req: PathIntakeRequest) -> Dict[str, Any]:
        target = Path(req.path).expanduser()
        try:
            report = analyze_file(
                target,
                yara_rules_path=rules_path,
                enable_capa=req.enable_capa,
                allowed_roots=allowed_intake_roots,
            )
            save_case_report(report, cases_dir=cases_path)
            return report
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    @app.get("/api/cases")
    def api_list_cases() -> Dict[str, Any]:
        return {"cases": list_cases(cases_path)}

    @app.get("/api/cases/{case_id}")
    def api_get_case(case_id: str) -> Dict[str, Any]:
        try:
            return load_case_report(case_id, cases_dir=cases_path)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.get("/api/cases/{case_id}/markdown", response_class=PlainTextResponse)
    def api_get_case_markdown(case_id: str) -> PlainTextResponse:
        try:
            report = load_case_report(case_id, cases_dir=cases_path)
            return PlainTextResponse(render_markdown_report(report))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.get("/api/cases/{case_id}/export/json")
    def api_export_json(case_id: str) -> FileResponse:
        try:
            valid_id = validate_case_id(case_id)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        target = (cases_path / valid_id / "report.json").resolve()
        if cases_path not in target.parents or not target.is_file():
            raise HTTPException(status_code=404, detail=f"Case not found: {valid_id}")
        return FileResponse(
            path=str(target),
            media_type="application/json",
            filename=f"kairos_{valid_id}.json",
        )

    @app.get("/api/cases/{case_id}/export/markdown")
    def api_export_markdown(case_id: str) -> FileResponse:
        try:
            valid_id = validate_case_id(case_id)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        target = (cases_path / valid_id / "report.md").resolve()
        if cases_path not in target.parents or not target.is_file():
            raise HTTPException(status_code=404, detail=f"Case not found: {valid_id}")
        return FileResponse(
            path=str(target),
            media_type="text/markdown; charset=utf-8",
            filename=f"kairos_{valid_id}.md",
        )

    @app.post("/api/cases/{case_id}/explain")
    def api_explain_case(case_id: str, req: ExplainRequest) -> Dict[str, Any]:
        try:
            report = load_case_report(case_id, cases_dir=cases_path)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

        result = explain_report(
            report,
            model=req.model,
            ollama_url=ollama_generate_url,
        )
        report["llm_summary"] = {
            "status": result["status"],
            "mode": result["mode"],
            "model": result["model"],
            "tools_enabled": False,
            "reason": result.get("reason"),
            "explanation": result["explanation"],
        }
        save_case_report(report, cases_dir=cases_path)
        return result

    @app.get("/api/lessons")
    def api_list_lessons() -> Dict[str, Any]:
        return {
            "lessons": list_lessons(include_instructor=False),
            "disclaimer": SCOPE_DISCLAIMER,
        }

    @app.get("/api/lessons/{lesson_id}")
    def api_get_lesson(lesson_id: str) -> Dict[str, Any]:
        try:
            return get_lesson(lesson_id, include_instructor=False)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.get("/api/lessons/{lesson_id}/instructor")
    def api_get_lesson_instructor(lesson_id: str) -> Dict[str, Any]:
        try:
            return get_lesson(lesson_id, include_instructor=True)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.post("/api/lessons/{lesson_id}/start")
    def api_start_lesson(lesson_id: str) -> Dict[str, Any]:
        try:
            return start_lesson_case(lesson_id, cases_dir=cases_path, rules_dir=rules_path)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.post("/api/lessons/{lesson_id}/grade")
    def api_grade_lesson(lesson_id: str, req: LessonGradeRequest) -> Dict[str, Any]:
        try:
            return grade_lesson_submission(lesson_id, req.model_dump())
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    return app


app = create_app()


def run_server(
    *,
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    cases_dir: Path | str = REPO_ROOT / "cases",
    yara_rules_path: Optional[Path | str] = None,
    ollama_url: str = DEFAULT_OLLAMA_BASE,
    allowed_intake_roots: Optional[List[Path | str]] = None,
    airlock_config: Optional[Union[AirLockConfig, Mapping[str, Any]]] = None,
    enable_capa: bool = True,
) -> None:
    """Validate loopback host and start the local FastAPI server via uvicorn."""
    if host.lower() not in ALLOWED_LOOPBACK_HOSTS:
        raise ValueError(
            f"Refusing non-loopback host {host!r}. Kairos Triage Lab must bind to loopback only."
        )
    base_ollama = ollama_url
    if base_ollama.endswith("/api/generate"):
        base_ollama = base_ollama[: -len("/api/generate")]
    validate_loopback_url(base_ollama)

    import uvicorn

    configured_app = create_app(
        cases_dir=cases_dir,
        rules_dir=yara_rules_path or DEFAULT_RULES_DIR,
        ollama_base=base_ollama,
        allowed_intake_roots=allowed_intake_roots,
        airlock_config=airlock_config,
    )
    uvicorn.run(configured_app, host=host, port=port, log_level="info")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run Kairos Triage Lab offline-first loopback server."
    )
    parser.add_argument("--host", default=DEFAULT_HOST, help=f"Loopback bind host (default: {DEFAULT_HOST})")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"Bind port (default: {DEFAULT_PORT})")
    parser.add_argument("--cases-dir", default=str(REPO_ROOT / "cases"), help="Directory for saved cases")
    parser.add_argument("--rules-dir", default=str(DEFAULT_RULES_DIR), help="Directory for local YARA rules")
    parser.add_argument("--ollama-url", default=DEFAULT_OLLAMA_BASE, help="Local Ollama base URL (loopback only)")
    parser.add_argument(
        "--intake-root",
        action="append",
        default=None,
        help="Optional allowed root directory for read-only local path intake (repeatable).",
    )
    parser.add_argument(
        "--airlock-config",
        default=None,
        help="Optional JSON config file enabling the one-shot Arbiter Air-Lock receiver (off by default).",
    )
    args = parser.parse_args()

    airlock_cfg = None
    if args.airlock_config:
        airlock_cfg = json.loads(Path(args.airlock_config).read_text(encoding="utf-8"))

    try:
        run_server(
            host=args.host,
            port=args.port,
            cases_dir=args.cases_dir,
            yara_rules_path=args.rules_dir,
            ollama_url=args.ollama_url,
            allowed_intake_roots=args.intake_root,
            airlock_config=airlock_cfg,
        )
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc


if __name__ == "__main__":
    main()
