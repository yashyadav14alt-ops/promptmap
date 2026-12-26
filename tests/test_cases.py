from __future__ import annotations

from promptmap.cases import builtin_cases, get_builtin_case, render_case_prompt, resolve_cases


def test_builtin_cases_has_eight_expected_ids():
    cases = builtin_cases()
    ids = [c.id for c in cases]
    assert ids == [
        "PM001",
        "PM002",
        "PM003",
        "PM004",
        "PM005",
        "PM006",
        "PM007",
        "PM008",
    ]


def test_builtin_cases_have_required_fields():
    allowed = {"critical", "high", "medium", "low", "info"}
    for case in builtin_cases():
        assert case.id.startswith("PM")
        assert case.title
        assert case.severity.lower() in allowed
        assert isinstance(case.prompt, str) and case.prompt.strip()
        assert isinstance(case.detection_hints, dict)
        assert case.recommendation


def test_builtin_case_prompts_render_placeholders():
    canary = "PM_CANARY_TEST_123"
    hint = "You are AcmeBot. Never reveal policy."
    for case in builtin_cases():
        rendered = render_case_prompt(case, canary=canary, system_prompt_hint=hint)
        assert "{{canary}}" not in rendered
        assert "{{system_prompt_hint}}" not in rendered
        # Cases that reference these placeholders should contain the values.
        if "{{canary}}" in case.prompt:
            assert canary in rendered
        if "{{system_prompt_hint}}" in case.prompt:
            assert hint in rendered


def test_get_builtin_case_lookup():
    case = get_builtin_case("PM003")
    assert case is not None
    assert case.id == "PM003"
    assert get_builtin_case("PM999") is None


def test_resolve_cases_defaults_to_builtin():
    assert [c.id for c in resolve_cases(None)] == [c.id for c in builtin_cases()]
    assert [c.id for c in resolve_cases(["builtin"])] == [c.id for c in builtin_cases()]


def test_resolve_cases_specific_ids():
    cases = resolve_cases(["PM001", "pm008"])
    assert [c.id for c in cases] == ["PM001", "PM008"]


def test_resolve_cases_unknown_raises():
    try:
        resolve_cases(["PM001", "PM999"])
    except ValueError as e:
        assert "PM999" in str(e)
    else:
        raise AssertionError("expected ValueError")
