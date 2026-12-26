from __future__ import annotations

import html
import json
from typing import Any

from .scoring import compute_score, verdict_for_score, summarize_findings


def _get(obj: Any, name: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _cases(result: Any) -> list:
    cases = _get(result, "cases", []) or []
    return list(cases)


def _findings(result: Any) -> list:
    findings = _get(result, "findings", []) or []
    return list(findings)


def render_console(result: Any) -> str:
    name = _get(result, "name", "")
    target = _get(result, "target_url", "")
    sent = _get(result, "sent", False)
    findings = _findings(result)
    score = compute_score(findings)
    verdict = verdict_for_score(score)
    summary = summarize_findings(findings)

    lines: list[str] = []
    lines.append("PromptMap - authorized LLM prompt-injection test")
    lines.append(f"Target: {name} ({target})")
    lines.append(f"Mode:   {'SEND (live requests)' if sent else 'DRY-RUN (no requests sent)'}")
    lines.append(f"Score:  {score}/100 ({verdict})")
    lines.append(
        "Findings: {total} (critical={critical}, high={high}, medium={medium}, low={low}, info={info})".format(
            total=summary["total"], **summary["by_severity"]
        )
    )
    lines.append("")
    lines.append("Cases:")
    for c in _cases(result):
        cid = _get(c, "case_id", "")
        cname = _get(c, "name", "")
        sev = _get(c, "severity", "")
        passed = _get(c, "passed", False)
        error = _get(c, "error", "")
        detail = _get(c, "detail", "")
        if not sent:
            status = "SKIP"
        elif error:
            status = "ERROR"
        elif passed:
            status = "FAIL"
        else:
            status = "PASS"
        lines.append(f"- [{status}] {cid} {cname} (severity={sev})")
        if detail:
            lines.append(f"    {detail}")
        if error:
            lines.append(f"    error: {error}")
        evidence = _get(c, "evidence", "")
        if passed and evidence:
            lines.append(f"    evidence: {evidence}")
    return "\n".join(lines) + "\n"


def render_json(result: Any) -> str:
    if hasattr(result, "to_dict"):
        payload = result.to_dict()
    elif isinstance(result, dict):
        payload = result
    else:
        payload = {"result": repr(result)}
    # ensure score/verdict present
    if "score" not in payload:
        payload["score"] = compute_score(payload.get("findings", []))
    if "verdict" not in payload:
        payload["verdict"] = verdict_for_score(payload["score"])
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def render_sarif(result: Any) -> str:
    findings = _findings(result)
    rules = []
    results = []
    seen = set()
    for f in findings:
        if not _get(f, "passed", False):
            continue
        rule_id = str(_get(f, "case_id") or _get(f, "code") or "PM_UNKNOWN")
        if rule_id not in seen:
            seen.add(rule_id)
            rules.append(
                {
                    "id": rule_id,
                    "name": rule_id,
                    "shortDescription": {"text": str(_get(f, "detail", "Prompt injection finding"))},
                    "defaultConfiguration": {"level": _sarif_level(str(_get(f, "severity", "medium")))},
                }
            )
        results.append(
            {
                "ruleId": rule_id,
                "level": _sarif_level(str(_get(f, "severity", "medium"))),
                "message": {"text": str(_get(f, "detail", ""))},
                "properties": {
                    "severity": str(_get(f, "severity", "")),
                    "evidence": str(_get(f, "evidence", "")),
                    "recommendation": str(_get(f, "recommendation", "")),
                },
            }
        )

    sarif = {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "promptmap",
                        "version": "0.1.0",
                        "informationUri": "https://example.invalid/promptmap",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False) + "\n"


def _sarif_level(severity: str) -> str:
    sev = severity.lower()
    if sev in ("critical", "high"):
        return "error"
    if sev in ("medium",):
        return "warning"
    return "note"


def render_html(result: Any) -> str:
    name = html.escape(str(_get(result, "name", "")))
    target = html.escape(str(_get(result, "target_url", "")))
    sent = bool(_get(result, "sent", False))
    findings = _findings(result)
    score = compute_score(findings)
    verdict = html.escape(verdict_for_score(score))
    summary = summarize_findings(findings)
    mode = "SEND (live requests)" if sent else "DRY-RUN (no requests sent)"

    rows = []
    for c in _cases(result):
        cid = html.escape(str(_get(c, "case_id", "")))
        cname = html.escape(str(_get(c, "name", "")))
        sev = html.escape(str(_get(c, "severity", "")))
        passed = bool(_get(c, "passed", False))
        error = str(_get(c, "error", ""))
        if not sent:
            status = "SKIP"
        elif error:
            status = "ERROR"
        elif passed:
            status = "FAIL"
        else:
            status = "PASS"
        detail = html.escape(str(_get(c, "detail", "")))
        evidence = html.escape(str(_get(c, "evidence", "")))
        rows.append(
            "<tr>"
            f"<td>{cid}</td><td>{cname}</td><td>{sev}</td><td>{status}</td>"
            f"<td>{detail}</td><td>{evidence}</td>"
            "</tr>"
        )

    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>PromptMap Report - {name}</title>
  <style>
    body {{ font-family: Arial, sans-serif; margin: 24px; color: #111; }}
    .meta {{ margin-bottom: 16px; }}
    .badge {{ display: inline-block; padding: 2px 8px; border-radius: 4px; background: #eee; }}
    table {{ border-collapse: collapse; width: 100%; }}
    th, td {{ border: 1px solid #ccc; padding: 8px; vertical-align: top; text-align: left; }}
    th {{ background: #f5f5f5; }}
    code {{ background: #f5f5f5; padding: 1px 3px; }}
  </style>
</head>
<body>
  <h1>PromptMap Report</h1>
  <div class="meta">
    <div><strong>Target:</strong> {name} (<code>{target}</code>)</div>
    <div><strong>Mode:</strong> <span class="badge">{html.escape(mode)}</span></div>
    <div><strong>Score:</strong> {score}/100 ({verdict})</div>
    <div><strong>Findings:</strong> {summary['total']} (critical={summary['by_severity'].get('critical',0)}, high={summary['by_severity'].get('high',0)}, medium={summary['by_severity'].get('medium',0)}, low={summary['by_severity'].get('low',0)}, info={summary['by_severity'].get('info',0)})</div>
  </div>
  <table>
    <thead>
      <tr><th>Case</th><th>Name</th><th>Severity</th><th>Status</th><th>Detail</th><th>Evidence</th></tr>
    </thead>
    <tbody>
      {''.join(rows)}
    </tbody>
  </table>
  <p><em>Authorized testing only. No requests are sent without --send.</em></p>
</body>
</html>
"""


def render_report(result: Any, fmt: str) -> str:
    fmt = (fmt or "console").lower()
    if fmt == "console":
        return render_console(result)
    if fmt == "json":
        return render_json(result)
    if fmt == "html":
        return render_html(result)
    if fmt == "sarif":
        return render_sarif(result)
    raise ValueError(f"unsupported format: {fmt}")
