"""Context-aware privacy risk analysis module built on privacy_engine.py.

Identifies combinations of personal details and contextual threat patterns
(identity profiling, unwanted contact, targeted phishing) strictly in memory
without double-counting individual detection scores or inventing findings.
"""

from __future__ import annotations

import re
from typing import Any

from privacy_engine import analyze_text, score_to_risk_level
from privacy_remediator import (
    build_privacy_safe_rewrite,
    generate_smart_recommendations,
)


MAX_CONTEXTUAL_SCORE = 40

# Verified context cue patterns (only evaluated as amplifiers when real PII is detected)
IDENTITY_CUE_PATTERN = re.compile(
    r"\b(?:kyc|aadhaar|aadhar|pan\s*(?:card|no|number)?|passport|voter\s*id|"
    r"ssn|national\s*id|employee\s*id|customer\s*id|user\s*id|profile|resume|cv|application)\b",
    re.IGNORECASE,
)

OUTREACH_CUE_PATTERN = re.compile(
    r"\b(?:call\s+me|whatsapp|contact\s+me|reach\s+me|dm\s+me|text\s+me|"
    r"public|directory|resume|cv|bio|listing)\b",
    re.IGNORECASE,
)

PHISHING_PRETEXT_CUE_PATTERN = re.compile(
    r"\b(?:otp|kyc|bank|upi|payment|invoice|parcel|delivery|courier|"
    r"verify|verification|password|reset|urgent|account|login|refund|suspended)\b",
    re.IGNORECASE,
)

SCORING_LIMITATIONS = [
    "Local regex rules only: detects email addresses, Indian mobile numbers, plausible date-of-birth formats, and common address/PIN patterns; it does not perform full semantic NER for person names, bank account numbers, or Aadhaar/PAN checksums.",
    "Dates without explicit DOB keywords (e.g., standalone event or invoice dates) may be flagged conservatively as potential dates of birth.",
    "Contextual cue matching checks explicit keywords in the submitted text and cannot verify real-world intent, sender authenticity, or external threat intelligence.",
    "Unstructured or heavily abbreviated addresses without street suffixes, unit prefixes, labels, or 6-digit PIN codes may not be matched.",
    "All analysis runs strictly in memory on the submitted text; no data is stored, logged, or sent to external AI APIs.",
]


def _contextual_risk_level(score: int) -> str:
    """Map contextual risk score (0-40) to a severity label."""
    if score <= 0:
        return "Minimal"
    if score <= 10:
        return "Low"
    if score <= 20:
        return "Medium"
    if score <= 30:
        return "High"
    return "Critical"


def _extract_cues(pattern: re.Pattern[str], text: str, limit: int = 5) -> list[str]:
    """Return unique matched context keywords preserving appearance order."""
    seen: set[str] = set()
    cues: list[str] = []
    for match in pattern.finditer(text):
        token = match.group(0).strip()
        lowered = token.lower()
        if lowered not in seen:
            seen.add(lowered)
            cues.append(token)
            if len(cues) >= limit:
                break
    return cues


def _group_findings_by_type(findings: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    grouped: dict[str, list[dict[str, Any]]] = {}
    for item in findings:
        grouped.setdefault(item["type"], []).append(item)
    return grouped


def _format_evidence_items(items: list[dict[str, Any]], max_items: int = 2) -> str:
    snippets = [f"'{entry['matched_text']}'" for entry in items[:max_items]]
    extra = len(items) - max_items
    joined = ", ".join(snippets)
    if extra > 0:
        joined += f" (+{extra} more)"
    return joined


def _identify_combinations(by_type: dict[str, list[dict[str, Any]]]) -> list[dict[str, Any]]:
    """List verified combinations of distinct PII types present in the input."""
    has_email = "email" in by_type
    has_mobile = "indian_mobile" in by_type
    has_dob = "dob" in by_type
    has_address = "address" in by_type
    has_contact = has_email or has_mobile

    combinations: list[dict[str, Any]] = []

    if has_dob and has_address and has_contact:
        involved = ["Potential DOB", "Physical Address"]
        if has_email:
            involved.append("Email")
        if has_mobile:
            involved.append("Indian Mobile")
        combinations.append(
            {
                "name": "Full Identity Profile Triad",
                "types": involved,
                "impact": "Links demographic identity, residence, and direct reachability in one payload.",
            }
        )
    else:
        if has_dob and has_address:
            combinations.append(
                {
                    "name": "Demographic + Residence Pair",
                    "types": ["Potential DOB", "Physical Address"],
                    "impact": "Combines birth date with physical location for identity correlation.",
                }
            )
        if has_dob and has_contact:
            contact_labels = []
            if has_email:
                contact_labels.append("Email")
            if has_mobile:
                contact_labels.append("Indian Mobile")
            combinations.append(
                {
                    "name": "Demographic + Contact Pair",
                    "types": ["Potential DOB", *contact_labels],
                    "impact": "Pairs verification-sensitive birth date with direct contact channels.",
                }
            )
        if has_address and has_contact:
            contact_labels = []
            if has_email:
                contact_labels.append("Email")
            if has_mobile:
                contact_labels.append("Indian Mobile")
            combinations.append(
                {
                    "name": "Location + Contact Pair",
                    "types": ["Physical Address", *contact_labels],
                    "impact": "Connects physical residence or PIN location with direct messaging/call targets.",
                }
            )

    if has_email and has_mobile:
        combinations.append(
            {
                "name": "Dual-Channel Contact Bundle",
                "types": ["Email", "Indian Mobile"],
                "impact": "Exposes both digital inbox and SIM-linked phone number for cross-channel targeting.",
            }
        )

    return combinations


def _evaluate_identity_profiling(
    text: str,
    by_type: dict[str, list[dict[str, Any]]],
) -> dict[str, Any] | None:
    """Evaluate identity profiling exposure without overlapping sub-rules."""
    has_email = "email" in by_type
    has_mobile = "indian_mobile" in by_type
    has_dob = "dob" in by_type
    has_address = "address" in by_type
    has_contact = has_email or has_mobile

    identity_cues = _extract_cues(IDENTITY_CUE_PATTERN, text)

    if has_dob and has_address and has_contact:
        evidence = [
            f"Date of birth indicator: {_format_evidence_items(by_type['dob'])}",
            f"Physical/postal location: {_format_evidence_items(by_type['address'])}",
        ]
        if has_mobile:
            evidence.append(f"Mobile number: {_format_evidence_items(by_type['indian_mobile'])}")
        if has_email:
            evidence.append(f"Email address: {_format_evidence_items(by_type['email'])}")
        if identity_cues:
            evidence.append(f"Identity/KYC context terms present: {', '.join(identity_cues)}")

        return {
            "id": "identity_profiling",
            "title": "Identity Profiling Exposure",
            "severity": "High",
            "points": 16,
            "explanation": (
                "Combining a date of birth, physical address, and direct contact details creates a "
                "high-confidence quasi-identifier bundle usable for KYC impersonation or dossier building."
            ),
            "evidence": evidence,
        }

    if (has_dob and has_address) or (has_dob and has_contact) or (has_address and has_contact):
        evidence: list[str] = []
        if has_dob:
            evidence.append(f"Date of birth indicator: {_format_evidence_items(by_type['dob'])}")
        if has_address:
            evidence.append(f"Physical/postal location: {_format_evidence_items(by_type['address'])}")
        if has_mobile:
            evidence.append(f"Mobile number: {_format_evidence_items(by_type['indian_mobile'])}")
        if has_email:
            evidence.append(f"Email address: {_format_evidence_items(by_type['email'])}")
        if identity_cues:
            evidence.append(f"Identity/KYC context terms present: {', '.join(identity_cues)}")

        severity = "High" if (has_dob and has_address) or (has_mobile and (has_dob or has_address)) else "Medium"
        return {
            "id": "identity_profiling",
            "title": "Identity Profiling Exposure",
            "severity": severity,
            "points": 10,
            "explanation": (
                "Multiple complementary personal attributes appear together, making it significantly easier "
                "to correlate records and profile an individual across services."
            ),
            "evidence": evidence,
        }

    if (has_dob or has_address) and identity_cues:
        evidence = []
        if has_dob:
            evidence.append(f"Date of birth indicator: {_format_evidence_items(by_type['dob'])}")
        if has_address:
            evidence.append(f"Physical/postal location: {_format_evidence_items(by_type['address'])}")
        evidence.append(f"Identity/KYC context terms present: {', '.join(identity_cues)}")

        return {
            "id": "identity_profiling",
            "title": "Identity Profiling Exposure",
            "severity": "Low",
            "points": 5,
            "explanation": (
                "An identity or location attribute appears alongside explicit KYC, account, or profile "
                "terminology, indicating structured personal record exposure."
            ),
            "evidence": evidence,
        }

    return None


def _evaluate_unwanted_contact(
    text: str,
    by_type: dict[str, list[dict[str, Any]]],
) -> dict[str, Any] | None:
    """Evaluate unwanted contact / harassment exposure from multi-channel or outreach context."""
    has_email = "email" in by_type
    has_mobile = "indian_mobile" in by_type
    has_address = "address" in by_type
    outreach_cues = _extract_cues(OUTREACH_CUE_PATTERN, text)

    if has_email and has_mobile and has_address:
        evidence = [
            f"Mobile channel: {_format_evidence_items(by_type['indian_mobile'])}",
            f"Email channel: {_format_evidence_items(by_type['email'])}",
            f"Physical location: {_format_evidence_items(by_type['address'])}",
        ]
        if outreach_cues:
            evidence.append(f"Outreach/public-listing cues: {', '.join(outreach_cues)}")
        return {
            "id": "unwanted_contact",
            "title": "Unwanted Contact & Harassment Exposure",
            "severity": "High",
            "points": 12,
            "explanation": (
                "Exposing an Indian mobile number, email address, and physical location simultaneously "
                "enables persistent cross-channel spam, unsolicited calls, and physical outreach."
            ),
            "evidence": evidence,
        }

    if has_email and has_mobile:
        evidence = [
            f"Mobile channel: {_format_evidence_items(by_type['indian_mobile'])}",
            f"Email channel: {_format_evidence_items(by_type['email'])}",
        ]
        if outreach_cues:
            evidence.append(f"Outreach/public-listing cues: {', '.join(outreach_cues)}")
        return {
            "id": "unwanted_contact",
            "title": "Unwanted Contact & Harassment Exposure",
            "severity": "Medium",
            "points": 10,
            "explanation": (
                "Both phone/SMS and email channels are exposed together, increasing vulnerability to "
                "automated spam campaigns, telemarketing, and cross-channel harassment."
            ),
            "evidence": evidence,
        }

    if has_address and (has_mobile or has_email):
        evidence = [f"Physical location: {_format_evidence_items(by_type['address'])}"]
        if has_mobile:
            evidence.append(f"Mobile channel: {_format_evidence_items(by_type['indian_mobile'])}")
        if has_email:
            evidence.append(f"Email channel: {_format_evidence_items(by_type['email'])}")
        return {
            "id": "unwanted_contact",
            "title": "Unwanted Contact & Harassment Exposure",
            "severity": "Medium" if has_mobile else "Low",
            "points": 8,
            "explanation": (
                "Combining a direct communication channel with a physical address broadens exposure "
                "from digital spam to physical-world unwanted contact."
            ),
            "evidence": evidence,
        }

    if (has_mobile or has_email) and outreach_cues:
        evidence = []
        if has_mobile:
            evidence.append(f"Mobile channel: {_format_evidence_items(by_type['indian_mobile'])}")
        if has_email:
            evidence.append(f"Email channel: {_format_evidence_items(by_type['email'])}")
        evidence.append(f"Outreach/public-listing cues: {', '.join(outreach_cues)}")
        return {
            "id": "unwanted_contact",
            "title": "Unwanted Contact & Harassment Exposure",
            "severity": "Low",
            "points": 4,
            "explanation": (
                "A direct contact identifier appears alongside public-sharing or invitation-to-contact "
                "phrases, increasing scraping and unsolicited outreach risk if posted externally."
            ),
            "evidence": evidence,
        }

    return None


def _evaluate_targeted_phishing(
    text: str,
    by_type: dict[str, list[dict[str, Any]]],
) -> dict[str, Any] | None:
    """Evaluate targeted phishing / social engineering exposure when reachable channels exist."""
    has_email = "email" in by_type
    has_mobile = "indian_mobile" in by_type
    has_dob = "dob" in by_type
    has_address = "address" in by_type

    if not (has_email or has_mobile):
        return None

    pretext_cues = _extract_cues(PHISHING_PRETEXT_CUE_PATTERN, text)

    channel_evidence: list[str] = []
    if has_mobile:
        channel_evidence.append(f"SMS/voice target: {_format_evidence_items(by_type['indian_mobile'])}")
    if has_email:
        channel_evidence.append(f"Email target: {_format_evidence_items(by_type['email'])}")

    if has_dob and has_address:
        evidence = [
            *channel_evidence,
            f"Birth-date pretext detail: {_format_evidence_items(by_type['dob'])}",
            f"Address pretext detail: {_format_evidence_items(by_type['address'])}",
        ]
        points = 10
        if pretext_cues:
            points = 12
            evidence.append(f"High-trust pretext terms: {', '.join(pretext_cues)}")

        return {
            "id": "targeted_phishing",
            "title": "Targeted Phishing & Social Engineering Exposure",
            "severity": "High",
            "points": points,
            "explanation": (
                "Exposing reachable channels alongside both date of birth and physical address lets "
                "attackers craft highly convincing spear-phishing, smishing, or courier/KYC scams."
            ),
            "evidence": evidence,
        }

    if has_dob or has_address:
        evidence = [*channel_evidence]
        if has_dob:
            evidence.append(f"Birth-date pretext detail: {_format_evidence_items(by_type['dob'])}")
        if has_address:
            evidence.append(f"Address pretext detail: {_format_evidence_items(by_type['address'])}")

        if pretext_cues:
            points = 10
            severity = "High"
            evidence.append(f"High-trust pretext terms: {', '.join(pretext_cues)}")
        else:
            points = 7
            severity = "Medium"

        return {
            "id": "targeted_phishing",
            "title": "Targeted Phishing & Social Engineering Exposure",
            "severity": severity,
            "points": points,
            "explanation": (
                "Combining a direct contact channel with personal attributes (DOB or address) enables "
                "tailored impersonation messages that appear legitimate to the recipient."
            ),
            "evidence": evidence,
        }

    if pretext_cues:
        evidence = [
            *channel_evidence,
            f"High-trust pretext terms: {', '.join(pretext_cues)}",
        ]
        return {
            "id": "targeted_phishing",
            "title": "Targeted Phishing & Social Engineering Exposure",
            "severity": "Medium",
            "points": 5,
            "explanation": (
                "A reachable contact identifier appears alongside sensitive transactional or "
                "verification terms (such as OTP, KYC, banking, or delivery), raising social-engineering context risk."
            ),
            "evidence": evidence,
        }

    return None


def analyze_with_context(text: str) -> dict[str, Any]:
    """Run individual PII detection followed by context-aware risk analysis.

    Returns separate individual and contextual risk breakdowns plus a combined
    transparent 0-100 overall risk score without double-counting.
    """
    individual_result = analyze_text(text)
    findings = individual_result["findings"]
    by_type = _group_findings_by_type(findings)

    combinations = _identify_combinations(by_type)

    contextual_risks: list[dict[str, Any]] = []
    for evaluator in (
        _evaluate_identity_profiling,
        _evaluate_unwanted_contact,
        _evaluate_targeted_phishing,
    ):
        outcome = evaluator(text, by_type)
        if outcome is not None:
            contextual_risks.append(outcome)

    contextual_breakdown = [
        {
            "label": risk["title"],
            "id": risk["id"],
            "severity": risk["severity"],
            "points": risk["points"],
            "reason": risk["explanation"],
        }
        for risk in contextual_risks
    ]

    ctx_raw_score = sum(risk["points"] for risk in contextual_risks)
    contextual_score = min(MAX_CONTEXTUAL_SCORE, ctx_raw_score)
    contextual_level = _contextual_risk_level(contextual_score)

    ind_breakdown = individual_result["score_breakdown"]
    ind_raw_score = sum(int(entry.get("points", 0)) for entry in ind_breakdown)
    individual_score = int(individual_result["risk_score"])
    individual_level = str(individual_result["risk_level"])

    raw_combined = individual_score + contextual_score
    overall_score = max(0, min(100, raw_combined))
    overall_level = score_to_risk_level(overall_score)

    score_audit = {
        "individual_raw_points": ind_raw_score,
        "individual_capped_points": individual_score,
        "individual_clamped": ind_raw_score > 100,
        "contextual_raw_points": ctx_raw_score,
        "contextual_capped_points": contextual_score,
        "contextual_clamped": ctx_raw_score > MAX_CONTEXTUAL_SCORE,
        "combined_raw_points": raw_combined,
        "overall_score": overall_score,
        "overall_clamped": raw_combined > 100,
        "equation_text": (
            f"Individual ({individual_score}) + Contextual ({contextual_score}) = "
            f"{raw_combined} -> Final {overall_score} / 100 (capped at 100)"
            if raw_combined > 100
            else f"Individual ({individual_score}) + Contextual ({contextual_score}) = {overall_score} / 100"
        ),
        "audit_verified": (
            individual_score == min(100, ind_raw_score)
            and contextual_score == min(MAX_CONTEXTUAL_SCORE, ctx_raw_score)
            and overall_score == min(100, individual_score + contextual_score)
        ),
    }

    safe_rewrite = build_privacy_safe_rewrite(text, findings)
    recommendations = generate_smart_recommendations(
        findings=findings,
        contextual_risk={
            "score": contextual_score,
            "level": contextual_level,
            "risks": contextual_risks,
        },
        overall_score=overall_score,
    )
    recommendation_summary = {
        "immediate": sum(1 for r in recommendations if r["priority"] == "Immediate"),
        "recommended": sum(1 for r in recommendations if r["priority"] == "Recommended"),
        "optional": sum(1 for r in recommendations if r["priority"] == "Optional"),
        "total": len(recommendations),
    }

    return {
        "status": "success",
        "risk_score": overall_score,
        "risk_level": overall_level,
        "summary": {
            **individual_result["summary"],
            "contextual_risk_count": len(contextual_risks),
            "combination_count": len(combinations),
        },
        "findings": findings,
        "category_breakdown": individual_result["category_breakdown"],
        "score_breakdown": ind_breakdown,
        "individual_risk": {
            "score": individual_score,
            "raw_score": ind_raw_score,
            "clamped": ind_raw_score > 100,
            "level": individual_level,
            "breakdown": ind_breakdown,
        },
        "contextual_risk": {
            "score": contextual_score,
            "raw_score": ctx_raw_score,
            "max_score": MAX_CONTEXTUAL_SCORE,
            "level": contextual_level,
            "combinations_detected": combinations,
            "risks": contextual_risks,
            "breakdown": contextual_breakdown,
        },
        "overall_risk": {
            "score": overall_score,
            "max_score": 100,
            "level": overall_level,
            "individual_contribution": individual_score,
            "contextual_contribution": contextual_score,
            "raw_sum": raw_combined,
            "clamped": raw_combined > 100,
            "formula": "min(100, individual_detection_score + contextual_risk_score)",
            "audit": score_audit,
        },
        "recommendations": recommendations,
        "recommendation_summary": recommendation_summary,
        "safe_rewrite": safe_rewrite,
        "masked_preview": individual_result["masked_preview"],
        "methodology": {
            "formula": "Overall Risk (0-100) = min(100, Individual Detection Score + Contextual Risk Score)",
            "individual_rules": (
                "Scored severity-first per category so text order never skews points: "
                "First finding per type: High +20, Medium +12, Low +6. "
                "Repeat findings of the same type: High +5, Medium +3, Low +2 (max +10 repeat points per type). "
                "No combination bonus is added here to avoid double-counting."
            ),
            "contextual_rules": (
                "Evaluates three non-overlapping contextual dimensions (max 40 pts total): "
                "Identity Profiling (0-16), Unwanted Contact (0-12), and Targeted Phishing (0-12). "
                "Requires real detected PII and never scores keywords alone."
            ),
            "limitations": SCORING_LIMITATIONS,
        },
        "storage_policy": "ephemeral_in_memory_only",
    }
