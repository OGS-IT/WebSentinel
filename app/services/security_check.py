"""Static comparison of untrusted page evidence; this module never executes content."""

import json
from collections import Counter
from typing import Any, Literal

from app.services.content_risk_features import (
    INJECTION_PATTERN,
    MAX_ELEMENTS,
    MAX_INPUT_CHARS,
    extract_content_features,
)

SecurityPolicy = Literal[
    "disabled",
    "evidence_only",
    "autonomous",
    "autonomous_evidence_only",
    "severe_only_llm",
]
SEVERE_SCRIPT_INDICATORS = frozenset({"eval", "atob", "fromCharCode", "obfuscated"})


def _signature(item: dict[str, Any]) -> str:
    return json.dumps(item, sort_keys=True, ensure_ascii=False)


def _classify(item: dict[str, Any]) -> str:
    indicators = set(item.get("indicators", []))
    if indicators & SEVERE_SCRIPT_INDICATORS:
        return "severe"
    if item.get("type") in {"iframe", "object", "embed", "meta"} and (
        item.get("external") or item.get("script_or_data_url")
    ):
        return "severe"
    return "informational"


def check_page_security(
    *,
    policy: str,
    page_url: str,
    current_html: str | None,
    baseline_html: str | None,
    baseline_unavailable: bool = False,
) -> dict[str, Any] | None:
    """Compare bounded features; incomplete comparisons require further review.

    A missing baseline represents an initial check, not an empty approved page.
    Returned excerpts and other feature values are untrusted.
    """
    if policy == "disabled":
        return None
    if policy not in {
        "evidence_only",
        "autonomous",
        "autonomous_evidence_only",
        "severe_only_llm",
    }:
        raise ValueError(f"Unknown security-check policy: {policy}")

    current = extract_content_features(current_html or "", page_url)
    baseline = (
        extract_content_features(baseline_html, page_url)
        if baseline_html is not None
        else None
    )
    current_items = [*current["elements"], *current["events"]]
    baseline_items = [*baseline["elements"], *baseline["events"]] if baseline else []
    remaining = Counter(_signature(item) for item in baseline_items)
    changed = []
    for item in current_items:
        signature = _signature(item)
        if remaining[signature]:
            remaining[signature] -= 1
        else:
            changed.append(item)
    severe = [item for item in changed if _classify(item) == "severe"]
    informational = [item for item in changed if _classify(item) != "severe"]

    removed = []
    for item in baseline_items:
        signature = _signature(item)
        if remaining[signature]:
            removed.append(item)
            remaining[signature] -= 1

    def injection_contexts(html: str) -> set[str]:
        bounded = html[:MAX_INPUT_CHARS]
        return {
            bounded[max(0, match.start() - 64):match.end() + 64]
            for index, match in enumerate(INJECTION_PATTERN.finditer(bounded))
            if index < MAX_ELEMENTS
        }

    current_injections = injection_contexts(current_html or "")
    baseline_injections = injection_contexts(baseline_html or "")
    if current_injections - baseline_injections:
        severe.append({
            "type": "prompt_injection",
            "samples_untrusted": current["prompt_injection_samples_untrusted"],
        })
    incomplete_reasons = []
    if current_html is None:
        incomplete_reasons.append("HTML corrente non disponibile")
    if baseline_unavailable:
        incomplete_reasons.append("HTML della baseline non disponibile")
    if current["incomplete"]:
        incomplete_reasons.append("HTML o indicatori correnti incompleti")
    if baseline and baseline["incomplete"]:
        incomplete_reasons.append("HTML o indicatori della baseline incompleti")
    incomplete = bool(incomplete_reasons)
    return {
        "policy": policy,
        "initial": baseline is None and not baseline_unavailable,
        "severe": severe,
        "informational": informational,
        "removed": removed,
        "incomplete": incomplete,
        "incomplete_reasons": incomplete_reasons,
        "removals": removed,
        "requires_review": bool(informational or incomplete),
        "requires_review_with_removals": bool(informational or removed or incomplete),
        "fallback_required": bool(
            (policy == "autonomous" and (informational or removed or incomplete))
            or (policy == "autonomous_evidence_only" and bool(severe))
            or (policy == "severe_only_llm" and bool(severe))
        ),
        "force_suspicious": policy in ("autonomous", "autonomous_evidence_only") and bool(severe),
    }
