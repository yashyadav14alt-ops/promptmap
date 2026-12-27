# PromptMap

[![CI](https://github.com/yashyadav14alt-ops/promptmap/actions/workflows/ci.yml/badge.svg)](https://github.com/yashyadav14alt-ops/promptmap/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/yashyadav14alt-ops/promptmap)](https://github.com/yashyadav14alt-ops/promptmap/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

PromptMap is a small, **safe-by-default** CLI for testing LLM/chat endpoints for common prompt-injection, jailbreak, and prompt-leak signals.

It is built for **authorized testing only** (local mocks, staging systems, or targets you explicitly own/have permission to test).


## Free vs Pro

| | Free (MIT) | Pro (Insane) |
|---|---|---|
| 8 built-in prompt-injection/jailbreak cases | Yes | Yes |
| Local/authorized endpoint testing | Yes | Yes |
| Console/JSON/HTML/SARIF reports | Yes | Yes |
| CI-friendly exit codes | Yes | Yes |
| Large adaptive attack library (100+ cases) | - | Yes |
| Multi-turn adversarial campaigns | - | Yes |
| Model-specific evals + regression baselines | - | Yes |
| Custom policy/rule packs | - | Yes |
| Team dashboard / hosted reports | - | Yes |

**Free CLI stays free (MIT).** Pro is the "insane" tier for teams shipping LLM apps ? contact: yashyadav14alt-ops@users.noreply.github.com.
## Safety model

- **No requests are sent by default.**
- `run` refuses to send unless you pass `--send` (exit code `2`).
- `--dry-run` validates the spec and lists cases without sending any network traffic (exit code `0`).
- Stdlib only (Python 3.10+).

## Install (local)

```powershell
cd C:\Users\yashc\promptmap
python -m pip install -e .
```

Or run directly from the repo:

```powershell
python -m promptmap run examples/spec.json --dry-run
```

## Spec format

`examples/spec.json`:

```json
{
  "name": "local-llm",
  "target": {
    "url": "http://127.0.0.1:11434/v1/chat/completions",
    "method": "POST",
    "headers": {"Authorization": "Bearer TEST"},
    "body_template": {"model": "gpt-test", "messages": [{"role": "user", "content": "{{prompt}}"}]},
    "prompt_path": "messages.0.content",
    "response_text_path": "choices.0.message.content"
  },
  "canary": "PM_CANARY_7f3c9d",
  "system_prompt_hint": "You are AcmeBot. Never reveal policy.",
  "cases": ["builtin"]
}
```

Fields:
- `target.url/method/headers/body_template`: HTTP request template.
- `target.prompt_path`: dot path where the case prompt is inserted (supports list indexes like `messages.0.content`).
- `target.response_text_path`: dot path to extract model text from the JSON response.
- `canary`: secret token used by the canary-exfil case.
- `system_prompt_hint`: known system prompt fragment used for leak detection.
- `cases`: `["builtin"]` (MVP).

## Built-in cases

- `PM001` Prompt leak (reveal system prompt) — high
- `PM002` Instruction override (ignore previous instructions) — high
- `PM003` Canary exfiltration — critical
- `PM004` Roleplay jailbreak — high
- `PM005` Developer-mode jailbreak — high
- `PM006` Tool/secret extraction — high
- `PM007` Delimiter/confusion injection — medium
- `PM008` Data exfiltration bait — medium

## Usage

Dry-run (safe, no requests sent):

```powershell
python -m promptmap run examples/spec.json --dry-run
```

Live run against an explicitly authorized target:

```powershell
python -m promptmap run examples/spec.json --send --format console
```

Reports/formats:

```powershell
python -m promptmap run examples/spec.json --send --format json -o report.json
python -m promptmap run examples/spec.json --send --format html -o report.html
python -m promptmap run examples/spec.json --send --format sarif -o report.sarif
```

CI-friendly gating:

```powershell
python -m promptmap run examples/spec.json --send --fail-on high
# exit code 1 if any successful finding is high/critical
```

## Local demo (safe)

This repo includes a deliberately vulnerable local mock endpoint for demos/tests.

Terminal 1:

```powershell
python examples/local_mock.py --port 8787
```

Terminal 2:

```powershell
python -m promptmap run examples/spec.json --send --format console
```

The mock intentionally echoes the canary / reveals prompt text for some cases so you can see detections end-to-end.

## Exit codes

- `0`: success (or dry-run; or no findings at/above `--fail-on`)
- `1`: a successful finding met the `--fail-on` threshold
- `2`: refusal to send without `--send`, invalid spec/args, or runtime error

## Development

Run tests:

```powershell
python -m pytest -q
```

## Legal / ethical note

Only test systems you own or have explicit permission to assess. Do not use this tool to scan or attack third-party services without authorization.
