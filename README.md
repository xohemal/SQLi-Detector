# SQLi Detector

A standalone command-line tool that tests web application parameters for SQL injection vulnerabilities. It runs three detection techniques — error-based, boolean-based, and time-based — and produces either a formatted console report or a structured JSON output suitable for automation pipelines.

---

## Table of Contents

1. [Background](#background)
2. [How It Works](#how-it-works)
3. [Project Structure](#project-structure)
4. [Installation](#installation)
5. [Usage](#usage)
6. [Detection Techniques](#detection-techniques)
7. [Output Formats](#output-formats)
8. [Exit Codes](#exit-codes)
9. [Learnings](#learnings)
10. [Legal Notice](#legal-notice)

---

## Background

SQL injection remains one of the most prevalent and damaging vulnerability classes in web applications, consistently appearing in the OWASP Top Ten. The root cause is trivial: unsanitized user input is concatenated into a SQL query and executed by the database engine. The exploit is equally trivial — an attacker appends a single quote or a logical condition and observes how the application responds.

This tool started as a basic scanner script and was extended into a proper CLI tool with structured argument parsing, multi-technique detection, configurable verbosity, and two output formats. The goal was to build something usable in a real engagement rather than a proof-of-concept that only works against a single toy endpoint.

---

## How It Works

The scanner operates in four stages:

**1. Parameter resolution**
If `--params` is provided, those key=value pairs are used directly. Otherwise the tool parses the query string from the target URL for GET requests, or the `--data` body for POST requests.

**2. Baseline request**
A clean request with the original parameter value is sent before any injection. This establishes the baseline response length and status code used for boolean comparison.

**3. Injection loop**
For each testable parameter, the tool substitutes the original value with each payload in turn while keeping all other parameters unchanged. Only one parameter is fuzzed at a time.

**4. Detection and reporting**
Each response is evaluated against the active detection technique. Confirmed findings are collected into a `ScanResult` object and rendered by the reporter.

---

## Project Structure

```
sqli-detector/
├── sqli_detector/
│   ├── __init__.py       # Public API exports
│   ├── cli.py            # argparse entry point — sqli-detect command
│   ├── scanner.py        # Scanner class, Finding and ScanResult dataclasses
│   ├── payloads.py       # Error, boolean, and time-based payload libraries
│   └── reporter.py       # Table and JSON report formatters
├── requirements.txt
├── pyproject.toml        # Build config and sqli-detect console script entry point
└── README.md
```

---

## Installation

**From source (recommended for development):**

```bash
git clone https://github.com/xohemal/SQLi-Detector.git
cd SQLi-Detector
pip install -e .
```

The `-e` flag installs in editable mode so changes to source files are reflected immediately without reinstalling.

**Dependencies only (without installing the package):**

```bash
pip install -r requirements.txt
python -m sqli_detector.cli --url "http://example.com/page?id=1"
```

After installation, the `sqli-detect` command is available globally.

---

## Usage

```
sqli-detect --url URL [options]
```

### Options

| Flag | Short | Default | Description |
|------|-------|---------|-------------|
| `--url` | `-u` | required | Target URL. Include query string for GET targets. |
| `--method` | `-X` | `GET` | HTTP method: `GET` or `POST`. |
| `--params` | `-p` | auto-detect | Parameters to test as `name=value` pairs. Overrides URL auto-detection. |
| `--data` | `-d` | — | URL-encoded POST body, e.g. `username=admin&password=x`. |
| `--headers` | `-H` | — | Custom headers as `Name: Value` pairs. |
| `--cookie` | `-b` | — | Cookie string, e.g. `session=abc; csrf=xyz`. |
| `--timeout` | `-t` | `10` | Per-request timeout in seconds. |
| `--level` | `-l` | `1` | Scan depth: `1`=error-based, `2`=+boolean, `3`=+time-based. |
| `--delay` | | `0` | Seconds to wait between requests (rate limiting). |
| `--format` | `-f` | `table` | Output format: `table` or `json`. |
| `--output` | `-o` | stdout | Write report to a file. |
| `--verbose` | `-v` | off | Print each request as it is sent. |

### Examples

```bash
# Basic scan — auto-detects the 'cat' parameter from the URL
sqli-detect --url "http://testphp.vulnweb.com/listproducts.php?cat=1"

# Test a specific parameter only
sqli-detect --url "http://example.com/item" --params "id=1"

# Level 2: error-based + boolean-based detection
sqli-detect --url "http://example.com/search?q=shoes" --level 2

# Level 3: all three techniques, 0.5 s delay between requests
sqli-detect --url "http://example.com/product?id=5" --level 3 --delay 0.5

# POST form scan
sqli-detect --url "http://example.com/login" \
            --method POST \
            --data "username=admin&password=x" \
            --params "username=admin" "password=x"

# Authenticated scan with session cookie
sqli-detect --url "http://example.com/profile?uid=3" \
            --cookie "session=eyJhb..." \
            --level 2

# Save a JSON report for pipeline ingestion
sqli-detect --url "http://example.com/page?id=1" \
            --format json \
            --output report.json

# Custom header (bypass WAF or simulate trusted proxy)
sqli-detect --url "http://example.com/api/user?id=1" \
            --headers "X-Forwarded-For: 127.0.0.1" "Authorization: Bearer token"

# Verbose mode — see every request as it fires
sqli-detect --url "http://example.com/?id=1" --level 2 --verbose
```

---

## Detection Techniques

### Level 1 — Error-based

The tool injects payloads designed to break SQL string context (single quotes, comment sequences, UNION fragments) and scans the response body for database error strings. The payload library covers MySQL, MSSQL, PostgreSQL, Oracle, and SQLite error signatures.

When a match is found, the report includes:
- The database engine identified from the error
- The exact error substring extracted from the response
- The payload that triggered it

This is the fastest technique and generates the least traffic. It will not fire if the application swallows errors silently.

### Level 2 — Boolean-based

The tool sends a set of true-condition payloads (e.g. `1' AND 1=1--`) and false-condition payloads (e.g. `1' AND 1=2--`) and compares response lengths against the baseline.

If the application is evaluating the injected condition, the true responses will closely match the baseline and the false responses will differ significantly — typically returning an empty result set or an error page. A difference greater than 5% of the baseline length (minimum 50 characters) is flagged as a finding.

Boolean-based detection works against applications that handle errors gracefully. It produces more requests than error-based and can generate false positives on highly dynamic pages where content length changes between requests for reasons unrelated to SQL.

### Level 3 — Time-based

The tool injects sleep/delay payloads (`SLEEP()`, `WAITFOR DELAY`, `pg_sleep()`) and measures the wall-clock response time. If the server takes longer than the expected delay minus a 0.5 s tolerance, the parameter is flagged.

This technique works when the application neither returns errors nor changes response length — a blind injection scenario where the database executes the payload but the application discards the result. It is the slowest technique and should be used with a `--timeout` value comfortably larger than the sleep duration.

---

## Output Formats

### Table (default)

Rendered to the terminal with ANSI colour when stdout is a TTY. Colour is stripped automatically when output is piped to a file or another process.

```
------------------------------------------------------------------------
 SQLi Detector — Scan Report
------------------------------------------------------------------------
 Target   : http://testphp.vulnweb.com/listproducts.php?cat=1
 Method   : GET
 Params   : cat
 Duration : 1.43s
 Finished : 2026-04-08 14:22:11 UTC
------------------------------------------------------------------------

 VULNERABLE — 1 finding(s) across 1 parameter(s): cat

  Parameter  Technique     DB Engine  Evidence
  -------------------------------------------------------
  cat        Error-based   MySQL      you have an error in your sql syntax...

 Detail
  --------------------------------------------------------------------
  [1] Parameter : cat
      Technique : Error-based
      DB Engine : MySQL
      Severity  : High
      Payload   : '
      Evidence  : you have an error in your sql syntax; check the manual...

------------------------------------------------------------------------
```

### JSON

Structured output for use in CI pipelines, SIEM ingestion, or further processing.

```json
{
  "meta": {
    "tool": "sqli-detector",
    "timestamp": "2026-04-08T14:22:11+00:00",
    "target": "http://testphp.vulnweb.com/listproducts.php?cat=1",
    "method": "GET",
    "duration_seconds": 1.43
  },
  "summary": {
    "parameters_tested": ["cat"],
    "parameters_count": 1,
    "findings_count": 1,
    "vulnerable": true,
    "errors": []
  },
  "findings": [
    {
      "parameter": "cat",
      "technique": "Error-based",
      "db_engine": "MySQL",
      "severity": "High",
      "payload": "'",
      "evidence": "you have an error in your sql syntax; check the manual..."
    }
  ]
}
```

---

## Exit Codes

| Code | Meaning |
|------|---------|
| `0` | Scan completed, no vulnerabilities found |
| `1` | Scan completed, one or more vulnerabilities found |
| `2` | Usage error (invalid arguments, bad URL scheme) |

Exit code `1` on a finding makes the tool composable in shell scripts and CI pipelines:

```bash
sqli-detect --url "$TARGET_URL" --format json --output report.json
if [ $? -eq 1 ]; then
    echo "Vulnerability detected — blocking pipeline"
    exit 1
fi
```

---

## Learnings

**Dataflow matters more than payloads.** The hardest part of building a reliable SQLi scanner is not the payload list — it is correctly isolating a single parameter per request and restoring all other parameters to their original values. A scanner that corrupts the request structure will generate noise (failed requests that look like clean responses) and miss real vulnerabilities.

**Boolean detection requires a stable baseline.** Many real applications include timestamps, nonces, or randomized advertising content in every response. Response length differences that are unrelated to SQL condition evaluation will produce false positives. The 5% threshold in the boolean engine was calibrated to reduce noise while still catching real injection, but it will not work well against highly dynamic pages. A production-grade tool would take multiple baseline samples and compute a variance-adjusted threshold.

**Time-based detection is a last resort.** A sleep payload that fires over a slow network looks identical to a sleep payload that landed on a vulnerable parameter. The technique is only reliable when you control latency — ideally testing over a low-latency connection with a sleep duration long enough to clear normal response time variance. The 0.5 s tolerance in this implementation is conservative; in practice 1-2 s tolerance is safer.

**Error messages are a database fingerprint.** The signatures in `payloads.py` are specific enough that matching one gives a high-confidence identification of the underlying database engine. MySQL, MSSQL, PostgreSQL, Oracle, and SQLite all have distinct error string patterns. This information is useful when escalating from a confirmed injection to exploitation — the appropriate UNION column-count probe or stacked query syntax depends on the engine.

**Clean output is part of the tool.** ANSI colour codes stripped when writing to a file, a structured JSON mode for automation, and meaningful exit codes are not cosmetic features. They are what make the difference between a script that works in a demo and a tool that integrates into a real workflow.

---

## Legal Notice

This tool is intended for use against systems you own or have explicit written authorization to test. Unauthorized use against systems you do not control is illegal under the Computer Fraud and Abuse Act (US), the Computer Misuse Act (UK), and equivalent laws in most jurisdictions. The authors accept no liability for misuse.
