"""Command-line interface for Kairos Triage Lab."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from . import __version__
from .llm_explainer import DEFAULT_OLLAMA_MODEL, DEFAULT_OLLAMA_URL, explain_report
from .server import DEFAULT_HOST, DEFAULT_PORT, run_server
from .triage import analyze_file, save_case_report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="kairos",
        description="Kairos Triage Lab — Offline-first static malware & artifact triage workbench.",
    )
    parser.add_argument("--version", action="version", version=f"kairos-triage {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    triage_p = subparsers.add_parser(
        "triage",
        help="Run static-only triage on a file (never executes the artifact).",
    )
    triage_p.add_argument("file", help="Path to the artifact file to inspect statically.")
    triage_p.add_argument(
        "--cases-dir",
        default="cases",
        help="Directory where case reports are saved (default: cases).",
    )
    triage_p.add_argument(
        "--yara-rules",
        default=None,
        help="Optional path to a YARA rule file or directory of .yar/.yara files.",
    )
    triage_p.add_argument(
        "--no-capa",
        action="store_true",
        help="Skip optional FLARE CAPA static analysis even if installed.",
    )
    triage_p.add_argument(
        "--explain",
        action="store_true",
        help="Generate a read-only local Ollama summary (falls back cleanly if offline).",
    )
    triage_p.add_argument(
        "--model",
        default=DEFAULT_OLLAMA_MODEL,
        help=f"Local Ollama model name for --explain (default: {DEFAULT_OLLAMA_MODEL}).",
    )
    triage_p.add_argument(
        "--ollama-url",
        default=DEFAULT_OLLAMA_URL,
        help=f"Loopback Ollama API URL (default: {DEFAULT_OLLAMA_URL}).",
    )
    triage_p.add_argument(
        "--json",
        action="store_true",
        dest="output_json",
        help="Print full JSON report to stdout.",
    )

    serve_p = subparsers.add_parser(
        "serve",
        help="Launch the loopback-only local web UI (default: http://127.0.0.1:8780).",
    )
    serve_p.add_argument(
        "--host",
        default=DEFAULT_HOST,
        help=f"Loopback bind address (default: {DEFAULT_HOST}).",
    )
    serve_p.add_argument(
        "--port",
        type=int,
        default=DEFAULT_PORT,
        help=f"TCP port to listen on (default: {DEFAULT_PORT}).",
    )
    serve_p.add_argument(
        "--cases-dir",
        default="cases",
        help="Directory for saved case reports (default: cases).",
    )
    serve_p.add_argument(
        "--yara-rules",
        default=None,
        help="Optional YARA rule file or directory.",
    )
    serve_p.add_argument(
        "--no-capa",
        action="store_true",
        help="Disable optional CAPA scans in the web UI.",
    )
    serve_p.add_argument(
        "--ollama-url",
        default=DEFAULT_OLLAMA_URL,
        help=f"Loopback Ollama API URL (default: {DEFAULT_OLLAMA_URL}).",
    )

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "triage":
        yara_path = Path(args.yara_rules) if args.yara_rules else None
        report = analyze_file(
            args.file,
            yara_rules_path=yara_path,
            enable_capa=not args.no_capa,
        )
        json_path, md_path = save_case_report(report, cases_dir=args.cases_dir)

        explanation_result = None
        if args.explain:
            explanation_result = explain_report(
                report,
                model=args.model,
                ollama_url=args.ollama_url,
            )

        if args.output_json:
            out = dict(report)
            if explanation_result is not None:
                out["llm_summary"] = explanation_result
            print(json.dumps(out, indent=2))
            return 0

        art = report["artifact"]
        print(f"Case ID   : {report['case_id']}")
        print(f"Filename  : {art['filename']} ({art['size_bytes']} bytes)")
        print(f"Type      : {art['file_type']['category']} — {art['file_type']['description']}")
        print(f"SHA-256   : {art['hashes']['sha256']}")
        print(f"Entropy   : {art['shannon_entropy']} ({art['entropy_classification']})")
        print(f"URLs / IPs: {len(report['strings']['urls'])} URL(s), {len(report['strings']['ips'])} IPv4(s)")
        print(f"Flags     : {len(report['heuristic_flags'])}")
        for flag in report["heuristic_flags"]:
            print(f"  - {flag}")
        print(f"Saved JSON: {json_path}")
        print(f"Saved MD  : {md_path}")

        if explanation_result is not None:
            print("\n--- Local LLM Summary ---")
            print(f"Status: {explanation_result['status']} ({explanation_result['mode']})")
            print(explanation_result["explanation"])
        return 0

    if args.command == "serve":
        run_server(
            host=args.host,
            port=args.port,
            cases_dir=args.cases_dir,
            yara_rules_path=args.yara_rules,
            ollama_url=args.ollama_url,
            enable_capa=not args.no_capa,
        )
        return 0

    parser.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
