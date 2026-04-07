"""
reporter.py — formats ScanResult into console table or JSON output.
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from typing import TextIO

from .scanner import ScanResult

# ANSI colour codes — disabled automatically when not writing to a TTY
_RED    = "\033[91m"
_GREEN  = "\033[92m"
_YELLOW = "\033[93m"
_BOLD   = "\033[1m"
_RESET  = "\033[0m"


def _c(code: str, text: str, stream: TextIO) -> str:
    """Apply colour code only when the stream is a real terminal."""
    if stream.isatty():
        return f"{code}{text}{_RESET}"
    return text


def print_table(result: ScanResult, stream: TextIO = sys.stdout) -> None:
    """Print a human-readable scan report to stream."""

    sep = "-" * 72

    stream.write("\n")
    stream.write(sep + "\n")
    stream.write(_c(_BOLD, " SQLi Detector — Scan Report", stream) + "\n")
    stream.write(sep + "\n")
    stream.write(f" Target   : {result.target_url}\n")
    stream.write(f" Method   : {result.method}\n")
    stream.write(f" Params   : {', '.join(result.parameters_tested) or '(none)'}\n")
    stream.write(f" Duration : {result.scan_duration:.2f}s\n")
    stream.write(f" Finished : {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}\n")
    stream.write(sep + "\n")

    if result.errors:
        stream.write("\n")
        stream.write(_c(_YELLOW, " Warnings:\n", stream))
        for err in result.errors:
            stream.write(f"   - {err}\n")

    if not result.findings:
        stream.write("\n")
        stream.write(
            _c(_GREEN, " No SQL injection vulnerabilities detected.\n", stream)
        )
        stream.write(sep + "\n\n")
        return

    # Summary line
    stream.write("\n")
    vuln_params = list(dict.fromkeys(f.parameter for f in result.findings))
    stream.write(
        _c(
            _RED,
            f" VULNERABLE — {len(result.findings)} finding(s) across "
            f"{len(vuln_params)} parameter(s): {', '.join(vuln_params)}\n",
            stream,
        )
    )
    stream.write("\n")

    # Column widths
    col_param     = max(len("Parameter"), max(len(f.parameter) for f in result.findings))
    col_technique = max(len("Technique"), max(len(f.technique) for f in result.findings))
    col_engine    = max(len("DB Engine"), max(len(f.db_engine or "Unknown") for f in result.findings))

    header = (
        f"  {'Parameter':<{col_param}}  "
        f"{'Technique':<{col_technique}}  "
        f"{'DB Engine':<{col_engine}}  "
        f"Evidence"
    )
    stream.write(_c(_BOLD, header, stream) + "\n")
    stream.write("  " + "-" * (len(header) - 2) + "\n")

    for f in result.findings:
        engine = f.db_engine or "Unknown"
        # Truncate evidence so it fits on one line
        evidence = f.evidence if len(f.evidence) <= 60 else f.evidence[:57] + "..."
        row = (
            f"  {f.parameter:<{col_param}}  "
            f"{f.technique:<{col_technique}}  "
            f"{engine:<{col_engine}}  "
            f"{evidence}"
        )
        stream.write(_c(_RED, row, stream) + "\n")

    stream.write("\n")

    # Per-finding detail block
    stream.write(_c(_BOLD, " Detail\n", stream))
    stream.write("  " + "-" * 68 + "\n")
    for i, f in enumerate(result.findings, 1):
        stream.write(f"  [{i}] Parameter : {f.parameter}\n")
        stream.write(f"      Technique : {f.technique}\n")
        stream.write(f"      DB Engine : {f.db_engine or 'Unknown'}\n")
        stream.write(f"      Severity  : {f.severity}\n")
        stream.write(f"      Payload   : {f.payload}\n")
        stream.write(f"      Evidence  : {f.evidence}\n")
        stream.write("\n")

    stream.write(sep + "\n\n")


def print_json(result: ScanResult, stream: TextIO = sys.stdout) -> None:
    """Print the scan result as a structured JSON document."""
    doc = {
        "meta": {
            "tool": "sqli-detector",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "target": result.target_url,
            "method": result.method,
            "duration_seconds": round(result.scan_duration, 3),
        },
        "summary": {
            "parameters_tested": result.parameters_tested,
            "parameters_count": len(result.parameters_tested),
            "findings_count": len(result.findings),
            "vulnerable": result.vulnerable,
            "errors": result.errors,
        },
        "findings": [
            {
                "parameter": f.parameter,
                "technique": f.technique,
                "db_engine": f.db_engine,
                "severity": f.severity,
                "payload": f.payload,
                "evidence": f.evidence,
            }
            for f in result.findings
        ],
    }
    json.dump(doc, stream, indent=2)
    stream.write("\n")
