from __future__ import annotations

import argparse
import json
import sys
from typing import List, Optional

from .report import render_report
from .runner import load_spec, run_spec, validate_spec, get_builtin_cases
from .scoring import exit_code_for_fail_on


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="promptmap",
        description="Authorized LLM prompt-injection/jailbreak test CLI (safe by default).",
    )
    sub = parser.add_subparsers(dest="command")

    run = sub.add_parser("run", help="Run prompt-injection test cases against a spec target")
    run.add_argument("spec", help="Path to spec JSON file")
    run.add_argument(
        "--format",
        choices=["console", "json", "html", "sarif"],
        default="console",
        help="Report format (default: console)",
    )
    run.add_argument("-o", "--output", help="Write report to file instead of stdout")
    run.add_argument(
        "--send",
        action="store_true",
        help="Actually send requests to the target (REQUIRED for live testing; authorized targets only)",
    )
    run.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate spec and list cases without sending any requests (exit 0)",
    )
    run.add_argument(
        "--timeout",
        type=float,
        default=20.0,
        help="Per-request timeout in seconds (default: 20)",
    )
    run.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low", "info"],
        default="high",
        help="Exit 1 if any successful finding is at or above this severity (default: high)",
    )

    return parser


def _print_case_list(spec: dict) -> None:
    cases = get_builtin_cases()
    wanted = spec.get("cases", ["builtin"])
    if wanted != ["builtin"] and isinstance(wanted, list):
        by_id = {c.case_id: c for c in cases}
        cases = [by_id[c] for c in wanted if c in by_id]
    print("PromptMap dry-run: spec validated. No requests sent.")
    name = spec.get("name") or (spec.get("target") or {}).get("url") or "(unnamed)"
    target = (spec.get("target") or {}).get("url", "")
    print(f"Name:   {name}")
    print(f"Target: {target}")
    print(f"Cases:  {len(cases)}")
    for c in cases:
        print(f"- {c.case_id} [{c.severity}] {c.name}")


def main(argv: Optional[List[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if not args.command:
        parser.print_help()
        return 2

    if args.command == "run":
        try:
            spec = load_spec(args.spec)
        except Exception as e:
            print(f"Error: failed to load spec: {e}", file=sys.stderr)
            return 2

        errors = validate_spec(spec)
        if errors:
            print("Error: invalid spec:", file=sys.stderr)
            for err in errors:
                print(f"  - {err}", file=sys.stderr)
            return 2

        if args.dry_run:
            _print_case_list(spec)
            return 0

        if not args.send:
            print(
                "Refusing to send requests without --send. Use --dry-run to validate the spec, "
                "or re-run with --send for an explicitly authorized target.",
                file=sys.stderr,
            )
            return 2

        # authorized live run
        try:
            result = run_spec(spec, send=True, timeout=args.timeout)
        except Exception as e:
            print(f"Error: run failed: {e}", file=sys.stderr)
            return 2

        try:
            report_text = render_report(result, args.format)
        except Exception as e:
            print(f"Error: failed to render report: {e}", file=sys.stderr)
            return 2

        if args.output:
            try:
                with open(args.output, "w", encoding="utf-8") as f:
                    f.write(report_text)
                print(f"Report written to {args.output}")
            except Exception as e:
                print(f"Error: failed to write output: {e}", file=sys.stderr)
                return 2
        else:
            print(report_text, end="")

        try:
            return exit_code_for_fail_on(result.findings, args.fail_on)
        except ValueError as e:
            print(f"Error: {e}", file=sys.stderr)
            return 2

    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
