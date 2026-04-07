"""
cli.py — argparse entry point for sqli-detect.
"""

from __future__ import annotations

import argparse
import sys
import urllib.parse

from .scanner import Scanner
from .reporter import print_table, print_json

DISCLAIMER = """
  LEGAL NOTICE: Only run this tool against systems you own or have explicit
  written permission to test. Unauthorized testing is illegal in most
  jurisdictions. The authors accept no liability for misuse.
"""


def parse_kv(raw: list[str]) -> dict[str, str]:
    """Parse a list of 'key=value' strings into a dict."""
    result = {}
    for item in raw or []:
        if "=" not in item:
            print(f"[!] Ignoring malformed key=value pair: {item!r}", file=sys.stderr)
            continue
        k, v = item.split("=", 1)
        result[k.strip()] = v.strip()
    return result


def parse_headers(raw: list[str]) -> dict[str, str]:
    """Parse a list of 'Header: Value' strings into a dict."""
    result = {}
    for item in raw or []:
        if ":" not in item:
            print(f"[!] Ignoring malformed header: {item!r}", file=sys.stderr)
            continue
        k, v = item.split(":", 1)
        result[k.strip()] = v.strip()
    return result


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sqli-detect",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=(
            "SQLi Detector — test web application parameters for SQL injection.\n"
            + DISCLAIMER
        ),
        epilog="""
examples:
  # Basic GET scan (auto-detects parameters from URL)
  sqli-detect --url "http://testphp.vulnweb.com/listproducts.php?cat=1"

  # Test a specific parameter, level 2 (error + boolean)
  sqli-detect --url "http://example.com/page" --params "id=1" --level 2

  # POST form with custom headers, save JSON report
  sqli-detect --url "http://example.com/login" \\
              --method POST \\
              --data "username=admin&password=x" \\
              --params "username=admin" "password=x" \\
              --headers "X-Forwarded-For: 127.0.0.1" \\
              --format json --output report.json

  # Full scan (all three techniques) with 0.5 s delay between requests
  sqli-detect --url "http://example.com/search?q=test" --level 3 --delay 0.5
        """,
    )

    parser.add_argument(
        "--url", "-u",
        required=True,
        metavar="URL",
        help="Target URL. Include query parameters for GET targets.",
    )
    parser.add_argument(
        "--method", "-X",
        default="GET",
        choices=["GET", "POST"],
        metavar="METHOD",
        help="HTTP method (default: GET).",
    )
    parser.add_argument(
        "--params", "-p",
        nargs="+",
        metavar="NAME=VALUE",
        help=(
            "Parameters to test, in key=value format. "
            "Overrides auto-detection from the URL query string."
        ),
    )
    parser.add_argument(
        "--data", "-d",
        metavar="STRING",
        help="URL-encoded POST body data, e.g. 'username=admin&password=x'.",
    )
    parser.add_argument(
        "--headers", "-H",
        nargs="+",
        metavar="'Name: Value'",
        help="Custom HTTP headers, e.g. 'Authorization: Bearer token'.",
    )
    parser.add_argument(
        "--cookie", "-b",
        metavar="COOKIE",
        help="Cookie string, e.g. 'session=abc123; csrf=xyz'.",
    )
    parser.add_argument(
        "--timeout", "-t",
        type=int,
        default=10,
        metavar="SECONDS",
        help="Per-request timeout in seconds (default: 10).",
    )
    parser.add_argument(
        "--level", "-l",
        type=int,
        default=1,
        choices=[1, 2, 3],
        metavar="LEVEL",
        help=(
            "Scan intensity: "
            "1=error-based only (fast), "
            "2=+boolean-based, "
            "3=+time-based (slowest). "
            "Default: 1."
        ),
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=0.0,
        metavar="SECONDS",
        help="Seconds to wait between requests (default: 0).",
    )
    parser.add_argument(
        "--format", "-f",
        dest="output_format",
        default="table",
        choices=["table", "json"],
        help="Output format: table (default) or json.",
    )
    parser.add_argument(
        "--output", "-o",
        metavar="FILE",
        help="Write report to FILE instead of stdout.",
    )
    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Print each request as it is sent.",
    )

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    # Validate URL scheme
    parsed = urllib.parse.urlparse(args.url)
    if parsed.scheme not in ("http", "https"):
        print(
            f"[!] Invalid URL scheme: '{parsed.scheme}'. Use http:// or https://",
            file=sys.stderr,
        )
        return 2

    # Parse structured arguments
    params = parse_kv(args.params) if args.params else None
    headers = parse_headers(args.headers) if args.headers else None

    # Parse --data string into a dict
    post_data: dict[str, str] = {}
    if args.data:
        post_data = dict(urllib.parse.parse_qsl(args.data))

    scanner = Scanner(
        url=args.url,
        method=args.method,
        params=params,
        data=post_data,
        headers=headers,
        cookies=args.cookie,
        timeout=args.timeout,
        level=args.level,
        delay=args.delay,
        verbose=args.verbose,
    )

    result = scanner.run()

    # Choose output stream
    if args.output:
        try:
            out_stream = open(args.output, "w", encoding="utf-8")
        except OSError as exc:
            print(f"[!] Cannot open output file: {exc}", file=sys.stderr)
            return 1
    else:
        out_stream = sys.stdout

    try:
        if args.output_format == "json":
            print_json(result, out_stream)
        else:
            print_table(result, out_stream)
    finally:
        if args.output:
            out_stream.close()
            print(f"[*] Report saved to {args.output}", file=sys.stderr)

    # Exit code: 0 = clean, 1 = vulnerable, 2 = usage error
    return 1 if result.vulnerable else 0


if __name__ == "__main__":
    sys.exit(main())
