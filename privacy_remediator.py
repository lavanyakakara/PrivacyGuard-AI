"""Local personalized remediation, meaning-preserving rewrite, and residual risk checks.

All transformations run strictly in memory using verified detection spans.
Never invents replacement personal information and never claims complete anonymization.
"""

from __future__ import annotations

import re
from typing import Any


PRIORITY_ORDER = {"Immediate": 1, "Recommended": 2, "Optional": 3}

_BRACKET_PLACEHOLDER_PATTERN = re.compile(r"\[redacted[^\]]*\]", re.IGNORECASE)
_RESIDUAL_DIGITS_PATTERN = re.compile(r"\b\d{6,}\b")
_RESIDUAL_ALPHANUM_ID_PATTERN = re.compile(
    r"\b(?:[A-Z]{5}\d{4}[A-Z]|[A-Z]{2,5}[-_]\d{3,})\b"
)
_RESIDUAL_CAP_PHRASE_PATTERN = re.compile(
    r"\b[A-Z][a-z]{2,18}(?:\s+[A-Z][a-z]{2,18}){1,2}\b"
)
_RESIDUAL_QUASI_ID_PATTERN = re.compile(
    r"\b(?:\d{1,2}\s+years?\s+old|age\s*[:\-]?\s*\d{1,3}|"
    r"(?:CEO|CTO|CFO|founder|director|manager)\s+(?:of|at)\s+[A-Z][A-Za-z0-9&.\s]{2,25})\b",
    re.IGNORECASE,
)

_COMMON_CAP_PHRASES = {
    "New Year",
    "United States",
    "United Kingdom",
    "Thank You",
    "Best Regards",
    "Kind Regards",
    "Good Morning",
    "Good Afternoon",
    "Good Evening",
    "Please Contact",
    "Privacy Policy",
    "Customer Support",
}


def _plural(count: int, singular: str, plural: str | None = None) -> str:
    if count == 1:
        return f"1 {singular}"
    return f"{count} {plural or singular + 's'}"


def _semantic_placeholder(finding: dict[str, Any]) -> str:
    """Choose a non-identifying, meaning-preserving placeholder for a finding."""
    data_type = finding.get("type", "")
    label = finding.get("label", "")
    severity = finding.get("severity", "")

    if data_type == "email":
        return "[redacted email]"
    if data_type == "indian_mobile":
        return "[redacted Indian phone number]"
    if data_type == "dob":
        return "[redacted date of birth]" if severity == "High" else "[redacted date]"
    if data_type == "address":
        if label == "Postal / PIN Code":
            return "[redacted postal code]"
        if label == "City & Postal Code":
            return "[redacted location]"
        return "[redacted address]"
    if data_type == "city_location":
        return "[redacted location]"
    if data_type == "person_name":
        return "[redacted name]"
    if data_type == "manual_entity":
        return "[redacted selected entity]"
    return "[redacted personal detail]"


def build_privacy_safe_rewrite(
    text: str,
    findings: list[dict[str, Any]],
) -> dict[str, Any]:
    """Rewrite text locally to mask detected and user-selected PII while preserving meaning.

    Returns the plain-text safe rewrite plus aligned before/after segments for
    visual diff highlighting. Never invents replacement personal details.
    """
    ordered = sorted(findings, key=lambda item: (item["start"], item["end"]))

    if not ordered:
        return {
            "safe_text": text,
            "replacement_count": 0,
            "rewritten_types": [],
            "before_segments": [{"kind": "text", "text": text}],
            "after_segments": [{"kind": "text", "text": text}],
        }

    before_segments: list[dict[str, Any]] = []
    after_segments: list[dict[str, Any]] = []
    safe_parts: list[str] = []
    rewritten_types: list[str] = []
    seen_types: set[str] = set()

    cursor = 0
    for item in ordered:
        start = int(item["start"])
        end = int(item["end"])
        if start < cursor or start >= end or end > len(text):
            continue

        if start > cursor:
            plain = text[cursor:start]
            before_segments.append({"kind": "text", "text": plain})
            after_segments.append({"kind": "text", "text": plain})
            safe_parts.append(plain)

        original_slice = text[start:end]
        placeholder = _semantic_placeholder(item)
        data_type = item.get("type", "")
        label = item.get("label", "Sensitive Detail")
        severity = item.get("severity", "Medium")

        if data_type and data_type not in seen_types:
            seen_types.add(data_type)
            rewritten_types.append(data_type)

        before_segments.append(
            {
                "kind": "highlight",
                "text": original_slice,
                "type": data_type,
                "label": label,
                "severity": severity,
                "replacement": placeholder,
            }
        )
        after_segments.append(
            {
                "kind": "masked",
                "text": placeholder,
                "type": data_type,
                "label": label,
                "severity": severity,
                "original": original_slice,
            }
        )
        safe_parts.append(placeholder)
        cursor = end

    if cursor < len(text):
        tail = text[cursor:]
        before_segments.append({"kind": "text", "text": tail})
        after_segments.append({"kind": "text", "text": tail})
        safe_parts.append(tail)

    return {
        "safe_text": "".join(safe_parts),
        "replacement_count": len(
            [seg for seg in after_segments if seg["kind"] == "masked"]
        ),
        "rewritten_types": rewritten_types,
        "before_segments": before_segments,
        "after_segments": after_segments,
    }


def assess_residual_exposure(
    safe_text: str,
    findings: list[dict[str, Any]],
) -> dict[str, Any]:
    """Inspect rewritten text for unmasked identifying clues and warn honestly.

    Never claims complete anonymization; flags concrete residual patterns when found.
    """
    scrubbed = _BRACKET_PLACEHOLDER_PATTERN.sub(" ", safe_text)
    signals: list[str] = []

    long_digits = _RESIDUAL_DIGITS_PATTERN.findall(scrubbed)
    if long_digits:
        sample = ", ".join(long_digits[:3])
        signals.append(
            f"Unmasked 6+ digit numeric sequence(s) remain ({sample}), which may represent account, ID, or reference numbers."
        )

    id_codes = _RESIDUAL_ALPHANUM_ID_PATTERN.findall(scrubbed)
    if id_codes:
        sample = ", ".join(id_codes[:3])
        signals.append(
            f"Unmasked alphanumeric identifier pattern(s) remain ({sample}), such as PAN-like or employee/ticket IDs."
        )

    cap_phrases = [
        phrase
        for phrase in _RESIDUAL_CAP_PHRASE_PATTERN.findall(scrubbed)
        if phrase not in _COMMON_CAP_PHRASES
    ]
    if cap_phrases:
        unique_phrases = list(dict.fromkeys(cap_phrases))[:3]
        signals.append(
            f"Unmasked capitalized multi-word phrase(s) remain ({', '.join(unique_phrases)}), which could be personal names, companies, or landmarks."
        )

    quasi_matches = _RESIDUAL_QUASI_ID_PATTERN.findall(scrubbed)
    if quasi_matches:
        unique_quasi = list(dict.fromkeys(q.strip() for q in quasi_matches))[:3]
        signals.append(
            f"Quasi-identifying role or age detail(s) remain ({', '.join(unique_quasi)})."
        )

    if signals:
        return {
            "complete_anonymization_guaranteed": False,
            "warning_level": "High",
            "headline": "Remaining Exposure Warning — Identifying Details May Still Remain",
            "summary": (
                "The Privacy-Safe Rewrite masked all detected patterns, but potential identifying clues "
                "still appear in the rewritten output. Complete anonymization is NOT guaranteed; "
                "review the signals below or add them via Manual Entity Selection."
            ),
            "remaining_signals": signals,
        }

    if not findings:
        return {
            "complete_anonymization_guaranteed": False,
            "warning_level": "Caution",
            "headline": "Verification Notice — Complete Anonymization Cannot Be Guaranteed",
            "summary": (
                "No supported PII patterns were detected, but local regex and heuristic rules cannot "
                "verify every domain-specific secret, uncommon name, or indirect context cue. "
                "Review manually before sharing externally."
            ),
            "remaining_signals": [],
        }

    return {
        "complete_anonymization_guaranteed": False,
        "warning_level": "Caution",
        "headline": "Remaining Exposure Caution — Complete Anonymization Is Not Guaranteed",
        "summary": (
            "All detected entities were masked locally, yet indirect clues (such as rare job titles, "
            "nicknames, project names, or surrounding context) can still enable re-identification. "
            "Use Manual Entity Selection for any remaining sensitive terms."
        ),
        "remaining_signals": [],
    }


def generate_smart_recommendations(
    findings: list[dict[str, Any]],
    contextual_risk: dict[str, Any],
    overall_score: int,
    residual_exposure: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Generate personalized recommendations prioritized as Immediate, Recommended, or Optional."""
    if not findings:
        recs = [
            {
                "priority": "Optional",
                "category": "Preventive Hygiene",
                "title": "Perform Manual Review for Non-Pattern Data",
                "detail": (
                    "Zero supported PII patterns were detected automatically. Optionally verify "
                    "that uncommon personal names, Aadhaar/PAN IDs, credentials, or internal project "
                    "secrets are not present, or add them via Manual Entity Selection."
                ),
                "affected_items": [],
            }
        ]
        if residual_exposure and residual_exposure.get("remaining_signals"):
            recs.insert(
                0,
                {
                    "priority": "Recommended",
                    "category": "Residual Exposure",
                    "title": "Review Flagged Unmasked Clues",
                    "detail": (
                        "Even without standard PII pattern matches, residual alphanumeric codes, "
                        "numbers, or capitalized phrases were spotted. Select any sensitive ones manually."
                    ),
                    "affected_items": residual_exposure["remaining_signals"][:2],
                },
            )
        return recs

    by_type: dict[str, list[dict[str, Any]]] = {}
    for item in findings:
        by_type.setdefault(item["type"], []).append(item)

    contextual_risks = {
        risk["id"]: risk for risk in contextual_risk.get("risks", [])
    }
    recommendations: list[dict[str, Any]] = []

    if "identity_profiling" in contextual_risks:
        risk = contextual_risks["identity_profiling"]
        sev = risk.get("severity", "Medium")
        priority = "Immediate" if sev == "High" else ("Recommended" if sev == "Medium" else "Optional")
        recommendations.append(
            {
                "priority": priority,
                "category": "Potential Contextual Risk",
                "title": "Decouple Linked Identity Attributes Before Sharing",
                "detail": (
                    f"Potential identity profiling risk ({sev} severity, +{risk.get('points', 0)} pts) was flagged "
                    "because complementary personal details appear together. Split or mask secondary "
                    "identifiers before sharing externally."
                ),
                "affected_items": risk.get("evidence", [])[:3],
            }
        )

    if "targeted_phishing" in contextual_risks:
        risk = contextual_risks["targeted_phishing"]
        sev = risk.get("severity", "Medium")
        priority = "Immediate" if sev == "High" else ("Recommended" if sev == "Medium" else "Optional")
        recommendations.append(
            {
                "priority": priority,
                "category": "Phishing Defense",
                "title": "Remove Pretext Anchors Paired With Contact Channels",
                "detail": (
                    f"Potential targeted phishing pretext risk ({sev} severity, +{risk.get('points', 0)} pts). "
                    "Scrub personal context anchors (DOB, address, name, or OTP/KYC terms) so reachable "
                    "channels cannot be paired with tailored lures."
                ),
                "affected_items": risk.get("evidence", [])[:3],
            }
        )

    if "indian_mobile" in by_type:
        mobiles = by_type["indian_mobile"]
        recommendations.append(
            {
                "priority": "Immediate",
                "category": "High-Severity Identifier",
                "title": f"Redact {_plural(len(mobiles), 'Indian Mobile Number')}",
                "detail": (
                    f"Detected {_plural(len(mobiles), 'High-severity Indian mobile number')}. "
                    "Mobile numbers are primary OTP/authentication vectors and invite direct spam or "
                    "SIM-linked targeting. Replace with [redacted Indian phone number]."
                ),
                "affected_items": [m["matched_text"] for m in mobiles[:3]],
            }
        )

    if "address" in by_type:
        addresses = by_type["address"]
        high_addrs = [a for a in addresses if a.get("severity") == "High"]
        med_addrs = [a for a in addresses if a.get("severity") != "High"]

        if high_addrs:
            recommendations.append(
                {
                    "priority": "Immediate",
                    "category": "Location Exposure",
                    "title": f"Mask {_plural(len(high_addrs), 'Physical Address', 'Physical Addresses')}",
                    "detail": (
                        f"Detected {_plural(len(high_addrs), 'High-severity physical address', 'High-severity physical addresses')}. "
                        "Street, flat, and locality details reveal exact residence or workplace locations."
                    ),
                    "affected_items": [a["matched_text"] for a in high_addrs[:3]],
                }
            )
        if med_addrs:
            recommendations.append(
                {
                    "priority": "Recommended",
                    "category": "Postal Location",
                    "title": f"Generalize {_plural(len(med_addrs), 'Postal / PIN Code')}",
                    "detail": (
                        f"Detected {_plural(len(med_addrs), 'Medium-severity postal or city-PIN pattern')}. "
                        "Remove the 6-digit PIN code when broad regional context is sufficient."
                    ),
                    "affected_items": [a["matched_text"] for a in med_addrs[:3]],
                }
            )

    if "dob" in by_type:
        dobs = by_type["dob"]
        high_dobs = [d for d in dobs if d.get("severity") == "High"]
        med_dobs = [d for d in dobs if d.get("severity") != "High"]

        if high_dobs:
            recommendations.append(
                {
                    "priority": "Immediate",
                    "category": "KYC / Identity Anchor",
                    "title": f"Strip {_plural(len(high_dobs), 'Explicit Date of Birth', 'Explicit Dates of Birth')}",
                    "detail": (
                        f"Detected {_plural(len(high_dobs), 'High-severity date of birth', 'High-severity dates of birth')} "
                        "with explicit DOB context. Birth dates are frequently used in KYC verification."
                    ),
                    "affected_items": [d["matched_text"] for d in high_dobs[:3]],
                }
            )
        if med_dobs:
            recommendations.append(
                {
                    "priority": "Recommended",
                    "category": "Ambiguous Date Exposure",
                    "title": f"Verify {_plural(len(med_dobs), 'Standalone Date Pattern')}",
                    "detail": (
                        f"Detected {_plural(len(med_dobs), 'Medium-severity date')} without a DOB label. "
                        "Confirm whether it represents a personal birth date; if so, mask or retain only the year."
                    ),
                    "affected_items": [d["matched_text"] for d in med_dobs[:3]],
                }
            )

    if "email" in by_type:
        emails = by_type["email"]
        email_priority = "Immediate" if overall_score >= 81 else "Recommended"
        recommendations.append(
            {
                "priority": email_priority,
                "category": "Digital Contact",
                "title": f"Mask {_plural(len(emails), 'Email Address', 'Email Addresses')}",
                "detail": (
                    f"Detected {_plural(len(emails), 'Medium-severity email address', 'Medium-severity email addresses')}. "
                    "Replace personal addresses with [redacted email] or a non-personal role alias."
                ),
                "affected_items": [e["matched_text"] for e in emails[:3]],
            }
        )

    if "person_name" in by_type:
        names = by_type["person_name"]
        has_med_name = any(n.get("severity") == "Medium" for n in names)
        recommendations.append(
            {
                "priority": "Recommended" if has_med_name else "Optional",
                "category": "Personal Identity",
                "title": f"Review & Mask {_plural(len(names), 'Detected Personal Name')}",
                "detail": (
                    f"Local heuristics flagged {_plural(len(names), 'potential personal name')}. "
                    "Replace names with [redacted name] or generic role labels (e.g., 'the applicant') before sharing."
                ),
                "affected_items": [n["matched_text"] for n in names[:3]],
            }
        )

    if "manual_entity" in by_type:
        manual_items = by_type["manual_entity"]
        recommendations.append(
            {
                "priority": "Recommended",
                "category": "Manual Selection",
                "title": f"Verify {_plural(len(manual_items), 'User-Selected Sensitive Entity', 'User-Selected Sensitive Entities')}",
                "detail": (
                    f"Masked {_plural(len(manual_items), 'occurrence')} marked via manual selection. "
                    "Check if related variants or nicknames also appear in the text."
                ),
                "affected_items": [m["matched_text"] for m in manual_items[:3]],
            }
        )

    if "city_location" in by_type:
        cities = by_type["city_location"]
        recommendations.append(
            {
                "priority": "Optional",
                "category": "Geographic Location",
                "title": f"Consider Generalizing {_plural(len(cities), 'City / Region Mention')}",
                "detail": (
                    f"Detected {_plural(len(cities), 'Low-severity city or regional location')}. "
                    "When combined with names or roles, cities can narrow identity—mask if exact region is unnecessary."
                ),
                "affected_items": [c["matched_text"] for c in cities[:3]],
            }
        )

    if "unwanted_contact" in contextual_risks:
        risk = contextual_risks["unwanted_contact"]
        sev = risk.get("severity", "Low")
        priority = "Recommended" if sev in {"High", "Medium"} else "Optional"
        recommendations.append(
            {
                "priority": priority,
                "category": "Outreach Surface",
                "title": "Consolidate or Suppress Public Contact Channels",
                "detail": (
                    f"Potential unwanted contact exposure ({sev} severity, +{risk.get('points', 0)} pts). "
                    "Avoid exposing multiple direct contact methods or public-outreach invitations together."
                ),
                "affected_items": risk.get("evidence", [])[:2],
            }
        )

    if residual_exposure and residual_exposure.get("remaining_signals"):
        recommendations.append(
            {
                "priority": "Recommended",
                "category": "Residual Exposure",
                "title": "Mask Remaining Uncaptured Clues Manually",
                "detail": (
                    "The post-rewrite scan spotted residual numbers, IDs, or capitalized phrases. "
                    "Use Manual Entity Selection before treating the rewritten text as sanitized."
                ),
                "affected_items": residual_exposure["remaining_signals"][:2],
            }
        )

    recommendations.append(
        {
            "priority": "Optional",
            "category": "Workflow Hygiene",
            "title": "Share the Privacy-Safe Rewrite Instead of Raw Text",
            "detail": (
                f"Use the local Privacy-Safe Rewrite ({_plural(len(findings), 'masked item')}) when "
                "sending prompts externally, while verifying no indirect clues remain."
            ),
            "affected_items": [],
        }
    )

    return sorted(
        recommendations,
        key=lambda item: PRIORITY_ORDER.get(item.get("priority", "Optional"), 3),
    )
