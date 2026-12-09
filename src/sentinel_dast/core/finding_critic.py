"""
Independent False-Positive Critic & Cross-Module Finding Correlator.

Evaluates Red Team and Blue Team findings deterministically to:
  1. Deduplicate overlapping findings reported by multiple modules/tools
  2. Boost confidence when independent modules corroborate the same issue
  3. Score evidence quality ('strong', 'moderate', 'weak', 'missing')
  4. Estimate false_positive_likelihood (0.0 - 1.0) and produce review recommendations
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def _normalize_key(finding: dict[str, Any]) -> tuple[str, str, str]:
    cwe = str(finding.get("cwe_id") or "").upper().strip()
    title = re.sub(r"[^a-z0-9]+", " ", str(finding.get("title") or "").lower()).strip()
    ev = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
    location = (
        str(finding.get("file_path") or ev.get("url") or ev.get("matched_at") or finding.get("target") or "")
        .lower()
        .strip()
    )
    return (cwe or title[:48], location[:120], title[:60] if not cwe else "")


@dataclass
class CriticAssessment:
    """Critic review output for a deduplicated finding."""

    title: str
    severity: str
    cwe_id: str
    corroborating_sources: list[str]
    evidence_quality: str  # strong, moderate, weak, missing
    false_positive_likelihood: float
    recommendation: str  # CONFIRMED_HIGH_CONFIDENCE, NEEDS_HUMAN_VERIFICATION, LIKELY_FALSE_POSITIVE
    notes: list[str] = field(default_factory=list)
    finding: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "title": self.title,
            "severity": self.severity,
            "cwe_id": self.cwe_id,
            "corroborating_sources": self.corroborating_sources,
            "evidence_quality": self.evidence_quality,
            "false_positive_likelihood": self.false_positive_likelihood,
            "recommendation": self.recommendation,
            "notes": self.notes,
            "finding": self.finding,
        }


def evaluate_and_correlate_findings(findings: list[dict[str, Any]]) -> dict[str, Any]:
    """Deduplicate, cross-correlate, and run independent critic scoring on findings."""
    grouped: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    for item in findings:
        if not isinstance(item, dict):
            continue
        key = _normalize_key(item)
        grouped.setdefault(key, []).append(item)

    assessments: list[CriticAssessment] = []
    duplicates_removed = 0

    for group in grouped.values():
        duplicates_removed += max(0, len(group) - 1)
        # Keep the highest-severity representative
        group.sort(key=lambda f: _SEVERITY_RANK.get(str(f.get("severity", "info")).lower(), 0), reverse=True)
        primary = dict(group[0])
        sources = sorted({str(f.get("tool") or f.get("module") or f.get("module_name") or "scanner") for f in group})

        ev = primary.get("evidence")
        notes: list[str] = []
        if isinstance(ev, dict) and len(ev) >= 2:
            ev_quality = "strong"
            fp_score = 0.15
        elif isinstance(ev, dict) and len(ev) == 1:
            ev_quality = "moderate"
            fp_score = 0.30
        elif ev:
            ev_quality = "weak"
            fp_score = 0.50
            notes.append("Evidence payload is minimal; manual reproduction recommended.")
        else:
            ev_quality = "missing"
            fp_score = 0.72
            notes.append("No supporting evidence attached to finding.")

        if len(sources) > 1:
            fp_score = max(0.05, fp_score - 0.12 * (len(sources) - 1))
            notes.append(f"Corroborated by {len(sources)} independent sources: {', '.join(sources)}.")

        raw_conf = primary.get("confidence")
        if isinstance(raw_conf, int | float):
            fp_score = round((fp_score + (1.0 - max(0.0, min(1.0, float(raw_conf))))) / 2.0, 2)
        else:
            fp_score = round(fp_score, 2)

        if not primary.get("remediation"):
            notes.append("Remediation guidance is missing.")

        if fp_score <= 0.20 and ev_quality in {"strong", "moderate"}:
            recommendation = "CONFIRMED_HIGH_CONFIDENCE"
        elif fp_score >= 0.65:
            recommendation = "LIKELY_FALSE_POSITIVE"
        else:
            recommendation = "NEEDS_HUMAN_VERIFICATION"

        assessments.append(
            CriticAssessment(
                title=str(primary.get("title") or "Finding"),
                severity=str(primary.get("severity") or "info").lower(),
                cwe_id=str(primary.get("cwe_id") or ""),
                corroborating_sources=sources,
                evidence_quality=ev_quality,
                false_positive_likelihood=fp_score,
                recommendation=recommendation,
                notes=notes,
                finding=primary,
            )
        )

    assessments.sort(key=lambda a: (_SEVERITY_RANK.get(a.severity, 0), -a.false_positive_likelihood), reverse=True)
    return {
        "input_count": len(findings),
        "unique_count": len(assessments),
        "duplicates_removed": duplicates_removed,
        "confirmed_high_confidence": sum(1 for a in assessments if a.recommendation == "CONFIRMED_HIGH_CONFIDENCE"),
        "needs_human_verification": sum(1 for a in assessments if a.recommendation == "NEEDS_HUMAN_VERIFICATION"),
        "likely_false_positive": sum(1 for a in assessments if a.recommendation == "LIKELY_FALSE_POSITIVE"),
        "assessments": [a.to_dict() for a in assessments],
    }
