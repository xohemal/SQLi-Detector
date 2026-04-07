"""
scanner.py — core scanning engine.

Runs three detection techniques against each testable parameter:
  1. Error-based  — inject payloads, scan response body for DB error strings
  2. Boolean-based — compare response length for true vs false conditions
  3. Time-based   — measure response time delta for sleep/delay payloads
"""

from __future__ import annotations

import time
import urllib.parse
from dataclasses import dataclass, field
from typing import Optional

import requests
from requests.exceptions import RequestException

from .payloads import (
    BOOLEAN_FALSE,
    BOOLEAN_TRUE,
    ERROR_PAYLOADS,
    ERROR_SIGNATURES,
    TIME_PAYLOADS,
)

# Suppress SSL warnings for testing environments
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


@dataclass
class Finding:
    parameter: str
    technique: str          # "Error-based" | "Boolean-based" | "Time-based"
    payload: str
    db_engine: Optional[str]
    evidence: str           # short human-readable justification
    severity: str = "High"  # always High for confirmed SQLi


@dataclass
class ScanResult:
    target_url: str
    method: str
    parameters_tested: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    scan_duration: float = 0.0

    @property
    def vulnerable(self) -> bool:
        return len(self.findings) > 0


class Scanner:
    def __init__(
        self,
        url: str,
        method: str = "GET",
        params: Optional[dict] = None,
        data: Optional[dict] = None,
        headers: Optional[dict] = None,
        cookies: Optional[str] = None,
        timeout: int = 10,
        level: int = 1,
        delay: float = 0.0,
        verbose: bool = False,
    ):
        self.url = url
        self.method = method.upper()
        self.base_params = params or {}
        self.base_data = data or {}
        self.timeout = timeout
        self.level = level          # 1=error only, 2=+boolean, 3=+time-based
        self.delay = delay
        self.verbose = verbose
        self.result = ScanResult(target_url=url, method=self.method)

        # Build session
        self._session = requests.Session()
        self._session.verify = False
        default_headers = {
            "User-Agent": "sqli-detector/1.0 (security audit)",
        }
        if headers:
            default_headers.update(headers)
        self._session.headers.update(default_headers)

        if cookies:
            for pair in cookies.split(";"):
                pair = pair.strip()
                if "=" in pair:
                    k, v = pair.split("=", 1)
                    self._session.cookies.set(k.strip(), v.strip())

    # ──────────────────────────────────────────────────────────────────────────
    # Public API
    # ──────────────────────────────────────────────────────────────────────────

    def run(self) -> ScanResult:
        start = time.monotonic()
        params_to_test = self._resolve_parameters()
        self.result.parameters_tested = list(params_to_test.keys())

        if self.verbose:
            print(f"[*] Target  : {self.url}")
            print(f"[*] Method  : {self.method}")
            print(f"[*] Params  : {', '.join(params_to_test.keys()) or '(none detected)'}")
            print(f"[*] Level   : {self.level}")
            print()

        if not params_to_test:
            self.result.errors.append(
                "No testable parameters found. "
                "Pass --params or include query string parameters in the URL."
            )
            self.result.scan_duration = time.monotonic() - start
            return self.result

        for param in params_to_test:
            if self.verbose:
                print(f"[*] Testing parameter: {param}")

            # Baseline request — used for boolean and time comparisons
            baseline = self._request(params_to_test, param, params_to_test[param])
            if baseline is None:
                self.result.errors.append(
                    f"Baseline request failed for parameter '{param}'. Skipping."
                )
                continue

            self._test_error_based(params_to_test, param, baseline)

            if self.level >= 2:
                self._test_boolean_based(params_to_test, param, baseline)

            if self.level >= 3:
                self._test_time_based(params_to_test, param)

            if self.delay:
                time.sleep(self.delay)

        self.result.scan_duration = time.monotonic() - start
        return self.result

    # ──────────────────────────────────────────────────────────────────────────
    # Detection techniques
    # ──────────────────────────────────────────────────────────────────────────

    def _test_error_based(self, base_params, param, baseline_resp):
        for payload in ERROR_PAYLOADS:
            resp = self._request(base_params, param, payload)
            if resp is None:
                continue

            db_engine, matched_str = self._match_error(resp.text)
            if db_engine:
                finding = Finding(
                    parameter=param,
                    technique="Error-based",
                    payload=payload,
                    db_engine=db_engine,
                    evidence=f'Response contained DB error string: "{matched_str}"',
                )
                self.result.findings.append(finding)
                if self.verbose:
                    print(f"  [!] {param} — Error-based ({db_engine}): {payload[:60]}")
                # One confirmed finding per technique per parameter is enough
                return

    def _test_boolean_based(self, base_params, param, baseline_resp):
        true_responses = []
        false_responses = []

        for payload in BOOLEAN_TRUE:
            resp = self._request(base_params, param, payload)
            if resp:
                true_responses.append(len(resp.text))

        for payload in BOOLEAN_FALSE:
            resp = self._request(base_params, param, payload)
            if resp:
                false_responses.append(len(resp.text))

        if not true_responses or not false_responses:
            return

        avg_true = sum(true_responses) / len(true_responses)
        avg_false = sum(false_responses) / len(false_responses)
        baseline_len = len(baseline_resp.text)

        # Significant difference between true and false responses indicates
        # the server is evaluating the injected condition.
        diff = abs(avg_true - avg_false)
        threshold = max(50, baseline_len * 0.05)  # 5% of baseline or 50 chars

        if diff > threshold:
            finding = Finding(
                parameter=param,
                technique="Boolean-based",
                payload=BOOLEAN_TRUE[0],
                db_engine=None,
                evidence=(
                    f"Response length differs significantly between true/false conditions "
                    f"(avg true={avg_true:.0f} chars, avg false={avg_false:.0f} chars, "
                    f"delta={diff:.0f} chars)"
                ),
            )
            self.result.findings.append(finding)
            if self.verbose:
                print(f"  [!] {param} — Boolean-based: delta={diff:.0f} chars")

    def _test_time_based(self, base_params, param):
        for db_engine, payload, expected_delay in TIME_PAYLOADS:
            t0 = time.monotonic()
            resp = self._request(base_params, param, payload, timeout=expected_delay + 6)
            elapsed = time.monotonic() - t0

            if resp is None:
                continue

            # Allow 0.5 s tolerance below the expected delay
            if elapsed >= (expected_delay - 0.5):
                finding = Finding(
                    parameter=param,
                    technique="Time-based",
                    payload=payload,
                    db_engine=db_engine,
                    evidence=(
                        f"Response delayed {elapsed:.2f}s with sleep payload "
                        f"(expected >= {expected_delay - 0.5}s)"
                    ),
                )
                self.result.findings.append(finding)
                if self.verbose:
                    print(
                        f"  [!] {param} — Time-based ({db_engine}): "
                        f"{elapsed:.2f}s delay"
                    )
                return

    # ──────────────────────────────────────────────────────────────────────────
    # Helpers
    # ──────────────────────────────────────────────────────────────────────────

    def _resolve_parameters(self) -> dict[str, str]:
        """
        Build the parameter map that will be fuzz-tested.
        Priority: --params flag > URL query string > POST data.
        """
        if self.base_params:
            return dict(self.base_params)

        parsed = urllib.parse.urlparse(self.url)
        qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        params = {k: v[0] for k, v in qs.items()}

        if self.method == "POST" and self.base_data:
            params.update(self.base_data)

        return params

    def _request(
        self,
        base_params: dict,
        inject_param: str,
        inject_value: str,
        timeout: Optional[int] = None,
    ) -> Optional[requests.Response]:
        """
        Send a single request with inject_value substituted for inject_param.
        Returns the Response or None on network error.
        """
        params = dict(base_params)
        params[inject_param] = inject_value

        # Strip existing query string from URL so we control all params
        parsed = urllib.parse.urlparse(self.url)
        clean_url = urllib.parse.urlunparse(parsed._replace(query=""))

        try:
            if self.method == "POST":
                resp = self._session.post(
                    clean_url,
                    data=params,
                    timeout=timeout or self.timeout,
                    allow_redirects=True,
                )
            else:
                resp = self._session.get(
                    clean_url,
                    params=params,
                    timeout=timeout or self.timeout,
                    allow_redirects=True,
                )
            return resp
        except RequestException as exc:
            if self.verbose:
                print(f"  [-] Request error ({inject_param}={inject_value!r}): {exc}")
            return None

    def _match_error(self, body: str) -> tuple[Optional[str], Optional[str]]:
        """
        Scan response body for known DB error signatures.
        Returns (db_engine, matched_string) or (None, None).
        """
        lower = body.lower()
        for engine, signatures in ERROR_SIGNATURES.items():
            for sig in signatures:
                if sig in lower:
                    # Return the first 80 chars surrounding the match for evidence
                    idx = lower.find(sig)
                    snippet = body[max(0, idx - 10): idx + 70].strip()
                    return engine, snippet
        return None, None
