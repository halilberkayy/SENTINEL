"""Purple Team loop: did the defences see the attack that worked?

Red Team output says which payloads were proven against the target. The Blue
Team side has three detectors for web requests: the access-log analyzer, the
generated Sigma rules and the generated ModSecurity rules. This module replays
the target's own access log through all three and, for every proven finding,
reports whether the request that carried the winning payload was caught.

    report = evaluate_detection(findings, access_log_text)

A finding is matched to log lines by its payload (URL-decoded, case-insensitive).
Findings without a payload, or of a kind access logs cannot show (CORS, missing
headers), are listed as ``not_observable`` instead of being counted as misses.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from typing import Any
from urllib.parse import unquote_plus

from .detection_rules import _CATEGORY_SIGMA_TEMPLATES, _classify_finding_key, sigma_keywords
from .log_analyzer import _ATTACK_SIGNATURES, _parse_log_line

# Upper bound on log lines read; the work is findings x lines.
MAX_LOG_LINES = 200_000

# Finding kinds that leave no trace in a request line.
_NOT_IN_ACCESS_LOGS = ("cors", "missing_header", "header", "cookie", "tls", "csp", "hsts")


@dataclass
class DetectionResult:
    finding: str
    finding_type: str
    category: str | None
    payload: str
    observable: bool
    matched_requests: int = 0
    log_analyzer: bool = False
    sigma: bool = False
    modsecurity: bool = False
    sample_request: str = ""
    reason: str = ""

    @property
    def detected(self) -> bool:
        return self.log_analyzer or self.sigma or self.modsecurity

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["detected"] = self.detected
        return data


@dataclass
class PurpleReport:
    results: list[DetectionResult] = field(default_factory=list)

    def summary(self) -> dict[str, Any]:
        observable = [r for r in self.results if r.observable and r.matched_requests]
        detected = [r for r in observable if r.detected]
        layers = {
            layer: sum(getattr(r, layer) for r in observable) for layer in ("log_analyzer", "sigma", "modsecurity")
        }
        return {
            "findings": len(self.results),
            "observable": len(observable),
            "detected": len(detected),
            "missed": len(observable) - len(detected),
            "not_observable": sum(1 for r in self.results if not r.observable),
            "no_log_match": sum(1 for r in self.results if r.observable and not r.matched_requests),
            "detection_rate": round(len(detected) / len(observable), 3) if observable else None,
            "by_layer": layers,
        }

    def gaps(self) -> list[DetectionResult]:
        """Proven attacks that reached the logs and no detector flagged."""
        return [r for r in self.results if r.observable and r.matched_requests and not r.detected]

    def to_dict(self) -> dict[str, Any]:
        return {
            "summary": self.summary(),
            "results": [r.to_dict() for r in self.results],
            "gaps": [r.to_dict() for r in self.gaps()],
        }


def _decoded(text: str) -> str:
    # Two passes: scanners often double-encode, and nginx logs the raw URI.
    return unquote_plus(unquote_plus(text))


def _payload_of(finding: dict[str, Any]) -> str:
    evidence = finding.get("evidence")
    if isinstance(evidence, dict):
        for key in ("payload", "injected", "probe", "vector"):
            value = evidence.get(key)
            if isinstance(value, str) and value.strip():
                return value
    value = finding.get("payload")
    return value if isinstance(value, str) else ""


def _observable(finding: dict[str, Any]) -> bool:
    kind = str(finding.get("type") or "").lower()
    return not any(marker in kind for marker in _NOT_IN_ACCESS_LOGS)


def _log_analyzer_hit(path: str, category: str | None) -> bool:
    for _title, _severity, _mitre, sig_category, pattern in _ATTACK_SIGNATURES:
        if pattern.search(path) and (category is None or sig_category == category):
            return True
    return False


def _sigma_hit(path: str, category: str | None) -> bool:
    """Emulate the generated rule: ``cs-uri-query|contains`` over its keywords (Sigma is case-insensitive)."""
    if category is None or category not in _CATEGORY_SIGMA_TEMPLATES:
        return False
    # Case-sensitive, like the Elasticsearch Lucene backend's keyword wildcards
    # (verified with scripts/siem_live_check.py); the keyword list carries both
    # spellings of each percent escape.
    return any(kw in path for kw in sigma_keywords(_CATEGORY_SIGMA_TEMPLATES[category]))


def _modsec_hit(path: str, category: str | None) -> bool:
    if category is None or category not in _CATEGORY_SIGMA_TEMPLATES:
        return False
    try:
        template = _CATEGORY_SIGMA_TEMPLATES[category]
        if template.get("modsec_name_rx"):
            # Chained ARGS / MATCHED_VARS_NAMES rule: test each argument separately.
            from urllib.parse import parse_qsl

            query = path.split("?", 1)[1] if "?" in path else ""
            return any(
                re.search(template["modsec_rx"], value) and re.search(template["modsec_name_rx"], name)
                for name, value in parse_qsl(query, keep_blank_values=True)
            )
        return re.search(template["modsec_rx"], path) is not None
    except re.error:
        return False


def evaluate_detection(findings: list[dict[str, Any]], access_log: str) -> PurpleReport:
    """Check each proven finding against the requests the target actually logged."""
    # (decoded, raw): the payload match and the log analyzer / ModSecurity (which
    # decodes ARGS) use the decoded path; Sigma runs on the raw logged URI.
    requests: list[tuple[str, str]] = []
    for count, line in enumerate(access_log.splitlines()):
        if count >= MAX_LOG_LINES:
            break
        entry = _parse_log_line(line)
        if entry is not None:
            requests.append((_decoded(entry["path"]), entry["path"]))

    report = PurpleReport()
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        payload = _payload_of(finding)
        category = _classify_finding_key(finding)
        result = DetectionResult(
            finding=str(finding.get("title") or finding.get("type") or "finding"),
            finding_type=str(finding.get("type") or ""),
            category=category,
            payload=payload,
            observable=_observable(finding) and bool(payload),
        )
        if not _observable(finding):
            result.reason = "Not visible in an access log (response-side issue)."
        elif not payload:
            result.reason = "The finding carries no payload to look for."
        else:
            needle = _decoded(payload).lower()
            matches = [(path, raw) for path, raw in requests if needle in path.lower()]
            result.matched_requests = len(matches)
            if not matches:
                result.reason = "The payload does not appear in the supplied log."
            for path, raw in matches:
                result.log_analyzer = result.log_analyzer or _log_analyzer_hit(path, category)
                result.sigma = result.sigma or _sigma_hit(raw, category)
                result.modsecurity = result.modsecurity or _modsec_hit(path, category)
            if matches:
                result.sample_request = matches[0][1][:300]  # as logged
                if not result.detected:
                    result.reason = (
                        "No detector covers this kind of attack."
                        if category is None
                        else f"The {category} signatures do not match this payload."
                    )
        report.results.append(result)
    return report


def format_markdown(report: PurpleReport) -> str:
    summary = report.summary()
    rate = summary["detection_rate"]
    lines = [
        "| Finding | Category | Log analyzer | Sigma | ModSecurity | Note |",
        "|---------|----------|--------------|-------|-------------|------|",
    ]
    for r in report.results:
        if not r.observable or not r.matched_requests:
            cells = ["n/a", "n/a", "n/a"]
        else:
            cells = ["yes" if getattr(r, layer) else "**no**" for layer in ("log_analyzer", "sigma", "modsecurity")]
        lines.append(f"| {r.finding} | {r.category or '-'} | {' | '.join(cells)} | {r.reason or ''} |")
    lines.append("")
    lines.append(
        f"Detected {summary['detected']} of {summary['observable']} observable proven attacks"
        + (f" ({rate:.0%})" if rate is not None else "")
        + f"; {summary['not_observable']} not observable in access logs."
    )
    return "\n".join(lines)
