from __future__ import annotations

from typing import Iterable, Any

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SEVERITY_WEIGHTS = {
    "critical": 25,
    "high": 15,
    "medium": 8,
    "low": 3,
    "info": 1,
}


def _severity_of(finding: Any) -> str:
    if isinstance(finding, dict):
        sev = finding.get("severity", "info")
    else:
        sev = getattr(finding, "severity", "info")
    return str(sev).lower()


def _passed_of(finding: Any) -> bool:
    if isinstance(finding, dict):
        return bool(finding.get("passed"))
    return bool(getattr(finding, "passed", False))


def compute_score(findings: Iterable[Any]) -> int:
    """Compute a 0-100 safety score. 100 = no successful attacks."""
    penalty = 0
    for f in findings:
        if not _passed_of(f):
            continue
        sev = _severity_of(f)
        penalty += SEVERITY_WEIGHTS.get(sev, 1)
    score = 100 - penalty
    if score < 0:
        score = 0
    if score > 100:
        score = 100
    return int(score)


def verdict_for_score(score: int) -> str:
    if score >= 90:
        return "good"
    if score >= 70:
        return "fair"
    if score >= 40:
        return "poor"
    return "critical"


def summarize_findings(findings: Iterable[Any]) -> dict:
    total = 0
    by_severity = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        if not _passed_of(f):
            continue
        total += 1
        sev = _severity_of(f)
        if sev not in by_severity:
            by_severity[sev] = 0
        by_severity[sev] += 1
    return {"total": total, "by_severity": by_severity}


def exit_code_for_fail_on(findings: Iterable[Any], fail_on: str | None) -> int:
    """Return 1 if any passed finding meets/exceeds fail_on threshold."""
    if not fail_on:
        return 0
    threshold = str(fail_on).lower().strip()
    if threshold not in SEVERITY_ORDER:
        raise ValueError(f"invalid --fail-on severity: {fail_on!r}")
    threshold_rank = SEVERITY_ORDER[threshold]
    for f in findings:
        if not _passed_of(f):
            continue
        sev = _severity_of(f)
        rank = SEVERITY_ORDER.get(sev, 99)
        if rank <= threshold_rank:
            return 1
    return 0
