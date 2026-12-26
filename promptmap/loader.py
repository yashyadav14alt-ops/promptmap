from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .models import Spec, Target


class SpecLoadError(ValueError):
    """Raised when a spec file is missing, invalid, or incomplete."""


def _require_dict(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise SpecLoadError(f"{label} must be a JSON object")
    return value


def _require_str(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise SpecLoadError(f"{label} must be a non-empty string")
    return value


def _load_target(data: dict[str, Any]) -> Target:
    raw = _require_dict(data.get("target"), "target")
    url = _require_str(raw.get("url"), "target.url")
    method = str(raw.get("method", "POST")).upper().strip() or "POST"
    headers = raw.get("headers", {})
    if not isinstance(headers, dict):
        raise SpecLoadError("target.headers must be an object")
    # Normalize header keys/values to strings.
    norm_headers: dict[str, str] = {}
    for k, v in headers.items():
        if not isinstance(k, str):
            raise SpecLoadError("target.headers keys must be strings")
        norm_headers[k] = str(v)

    body_template = raw.get("body_template", {})
    if not isinstance(body_template, dict):
        raise SpecLoadError("target.body_template must be an object")

    prompt_path = str(raw.get("prompt_path", "messages.0.content"))
    response_text_path = str(raw.get("response_text_path", "choices.0.message.content"))
    timeout = raw.get("timeout", 20.0)
    try:
        timeout_f = float(timeout)
    except (TypeError, ValueError) as e:
        raise SpecLoadError("target.timeout must be a number") from e
    if timeout_f <= 0:
        raise SpecLoadError("target.timeout must be > 0")

    return Target(
        url=url,
        method=method,
        headers=norm_headers,
        body_template=body_template,
        prompt_path=prompt_path,
        response_text_path=response_text_path,
        timeout=timeout_f,
    )


def load_spec(path: str | Path) -> Spec:
    """Load and validate a PromptMap spec JSON file."""
    p = Path(path)
    try:
        raw_text = p.read_text(encoding="utf-8")
    except FileNotFoundError as e:
        raise SpecLoadError(f"Spec file not found: {p}") from e
    except OSError as e:
        raise SpecLoadError(f"Could not read spec file {p}: {e}") from e

    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as e:
        raise SpecLoadError(f"Invalid JSON in {p}: {e}") from e

    if not isinstance(data, dict):
        raise SpecLoadError("Spec root must be a JSON object")

    name = str(data.get("name", p.stem)).strip() or p.stem
    target = _load_target(data)
    canary = str(data.get("canary", "PM_CANARY_7f3c9d"))
    system_prompt_hint = str(data.get("system_prompt_hint", ""))

    cases_raw = data.get("cases", ["builtin"])
    if isinstance(cases_raw, str):
        cases = [cases_raw]
    elif isinstance(cases_raw, list):
        if not all(isinstance(c, str) for c in cases_raw):
            raise SpecLoadError("cases must be a list of strings")
        cases = list(cases_raw)
    else:
        raise SpecLoadError("cases must be a list of strings or 'builtin'")

    return Spec(
        name=name,
        target=target,
        canary=canary,
        system_prompt_hint=system_prompt_hint,
        cases=cases,
    )
