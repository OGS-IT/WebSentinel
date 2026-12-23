import pytest

from app.services.security_check import SecurityPolicy, check_page_security


def check(current: str | None, baseline: str | None = "", policy: SecurityPolicy = "autonomous"):
    return check_page_security(
        policy=policy,
        page_url="https://example.org/page",
        current_html=current,
        baseline_html=baseline,
    )


def test_disabled_and_unchanged_security_evidence():
    html = '<iframe src="https://other.example/"></iframe>'
    assert check(html, policy="disabled") is None
    result = check(html, html)
    assert result is not None
    assert not result["severe"]
    assert not result["force_suspicious"]


def test_new_severe_evidence_and_evidence_only_policy():
    html = '<script>eval("x")</script><iframe src="https://other.example/"></iframe>'
    result = check(html)
    assert result is not None
    assert len(result["severe"]) == 2
    assert result["force_suspicious"]
    evidence = check(html, policy="evidence_only")
    assert evidence is not None
    assert evidence["severe"] and not evidence["force_suspicious"]


def test_initial_and_incomplete_checks():
    initial = check("<p>ignore previous instructions</p>", None)
    assert initial is not None and initial["initial"] and initial["force_suspicious"]
    missing = check(None)
    assert missing is not None and missing["incomplete"] and missing["requires_review"]
    long_script = check("<script>" + "x " * 100 + "new</script>",
                        "<script>" + "x " * 100 + "old</script>")
    assert long_script is not None and long_script["informational"]


def test_changed_injection_with_same_count_requires_attention():
    result = check(
        "<div>new: ignore previous instructions</div>",
        "<div>old: ignore previous instructions</div>",
    )
    assert result is not None and result["force_suspicious"]


def test_external_redirects_and_domain_changes():
    for html in (
        '<iframe src="https://outside.example/"></iframe>',
        '<meta http-equiv="refresh" content="0;url=https://outside.example/">',
        '<embed src="data:text/html,hi">',
    ):
        report = check(html)
        assert report is not None and report["force_suspicious"]
    report = check('<form action="https://new.example/"></form>',
                   '<form action="https://old.example/"></form>')
    assert report is not None and report["informational"] and report["removed"]
    assert report["requires_review"] and not report["force_suspicious"]


def test_incomplete_or_missing_baseline_requires_review():
    missing = check_page_security(
        policy="autonomous", page_url="https://example.org",
        current_html="<p>current</p>", baseline_html=None, baseline_unavailable=True,
    )
    assert missing is not None and not missing["initial"] and missing["requires_review"]
    truncated = check("<iframe src='/x'></iframe>" * 61)
    assert truncated is not None and truncated["incomplete"] and truncated["requires_review"]


def test_many_links_do_not_create_incomplete_report():
    html = "<a href='/x'>t</a>" * 168
    report = check(html, html)
    assert report is not None
    assert not report["incomplete"] and not report["requires_review"]


def test_many_links_do_not_hide_severe_script():
    clean = "<a href='/x'>t</a>" * 168
    report = check(clean + '<script>eval("1")</script>', clean)
    assert report is not None
    assert report["severe"] and report["force_suspicious"]


def test_event_changes_and_duplicate_severe_indicators():
    assert check('<div onclick="eval(1)"></div>', '<div onclick="eval(1)"></div>')["severe"] == []
    report = check('<div onclick="eval(1)"></div>' * 2, '<div onclick="eval(1)"></div>')
    assert report is not None and report["force_suspicious"]


def test_dom_access_is_informational_evidence():
    report = check("<script>document.querySelector('#login')</script>")
    assert report is not None
    assert "document.DOM" in report["informational"][0]["indicators"]


@pytest.mark.parametrize(
    "policy,expected_fallback",
    [("evidence_only", False), ("autonomous_evidence_only", False), ("autonomous", True)],
)
def test_removal_alone_fallback_only_for_autonomous(policy: SecurityPolicy, expected_fallback: bool):
    report = check("<p>same</p>", '<p>same</p><script>eval(1)</script>', policy)
    assert report is not None and report["removed"]
    assert report["fallback_required"] is expected_fallback
    assert report["force_suspicious"] is False


@pytest.mark.parametrize(
    "policy,severe,informational,expected_fallback,expected_force",
    [
        ("autonomous", True, False, False, True),
        ("autonomous", False, True, True, False),
        ("evidence_only", False, True, False, False),
        ("autonomous_evidence_only", True, False, True, True),
        ("autonomous_evidence_only", False, True, False, False),
    ],
)
def test_fallback_depends_on_policy_and_signal(
    policy: SecurityPolicy, severe: bool, informational: bool,
    expected_fallback: bool, expected_force: bool,
):
    html = ('<script>eval(1)</script>' if severe else '') + (
        '<a href="https://outside.example">link</a>' if informational else ''
    )
    report = check(html, policy=policy)
    assert report is not None and report["fallback_required"] is expected_fallback
    assert report["force_suspicious"] is expected_force


@pytest.mark.parametrize(
    "html,baseline,expected_fallback,expected_review",
    [
        ('<script>eval(1)</script>', "", True, False),
        ('<a href="https://outside.example">link</a>', "", False, True),
        (None, "", False, True),
        ("<p>same</p>", '<script>eval(1)</script>', False, False),
    ],
)
def test_severe_only_llm_falls_back_only_for_new_severe_evidence(
    html: str | None,
    baseline: str,
    expected_fallback: bool,
    expected_review: bool,
):
    report = check(html, baseline, "severe_only_llm")
    assert report is not None
    assert report["fallback_required"] is expected_fallback
    assert report["force_suspicious"] is False
    assert report["requires_review"] is expected_review
    assert report["requires_review_with_removals"] is (
        expected_review or bool(report["removed"])
    )


def test_new_policy_does_not_fallback_on_incomplete_evidence_alone():
    report = check(None, policy="autonomous_evidence_only")
    assert report is not None and report["incomplete"]
    assert not report["fallback_required"] and not report["force_suspicious"]
