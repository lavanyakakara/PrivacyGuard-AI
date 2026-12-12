"""Local regex-based personal data exposure detection and risk scoring engine.

All inspection runs strictly in memory without persisting any submitted text.
"""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any


MAX_INPUT_LENGTH = 50_000
MAX_MANUAL_ENTITIES = 25
MAX_MANUAL_ENTITY_LENGTH = 120

SEVERITY_RANK = {"Low": 1, "Medium": 2, "High": 3}

# Transparent individual detection scoring weights (combinations are scored separately
# in context_analyzer.py to avoid double-counting).
SEVERITY_FIRST_POINTS = {"High": 20, "Medium": 12, "Low": 6}
SEVERITY_REPEAT_POINTS = {"High": 5, "Medium": 3, "Low": 2}
MAX_REPEAT_BONUS_PER_TYPE = 10

# Compiled regex patterns
EMAIL_PATTERN = re.compile(
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
)

# Indian mobile numbers: 10 digits starting with 6-9, optional +91 / 91 / 0 prefix
INDIAN_MOBILE_PATTERN = re.compile(
    r"(?<!\d)(?:(?:\(\+?91\)|\+?91|0)[\s.-]?)?[6-9]\d{4}[\s.-]?\d{5}(?!\d)"
)

# Date formats that may represent a Date of Birth (numeric & textual)
_MONTH_NAMES = (
    r"(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|"
    r"Jul(?:y)?|Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)"
)

DOB_NUMERIC_DMY_PATTERN = re.compile(
    r"\b(?P<day>0?[1-9]|[12]\d|3[01])(?P<sep>[/\-.])(?P<month>0?[1-9]|1[0-2])(?P=sep)(?P<year>(?:19|20)\d{2})\b"
)

DOB_NUMERIC_YMD_PATTERN = re.compile(
    r"\b(?P<year>(?:19|20)\d{2})(?P<sep>[/\-.])(?P<month>0?[1-9]|1[0-2])(?P=sep)(?P<day>0?[1-9]|[12]\d|3[01])\b"
)

DOB_TEXT_DMY_PATTERN = re.compile(
    rf"\b(?P<day>0?[1-9]|[12]\d|3[01])(?:st|nd|rd|th)?[\s,.-]+(?P<month>{_MONTH_NAMES})[\s,.-]+(?P<year>(?:19|20)\d{{2}})\b",
    re.IGNORECASE,
)

DOB_TEXT_MDY_PATTERN = re.compile(
    rf"\b(?P<month>{_MONTH_NAMES})[\s.]+(?P<day>0?[1-9]|[12]\d|3[01])(?:st|nd|rd|th)?(?:,\s*|\s+)(?P<year>(?:19|20)\d{{2}})\b",
    re.IGNORECASE,
)

DOB_SHORT_CONTEXT_PATTERN = re.compile(
    r"\b(?:dob|d\.o\.b\.?|date\s+of\s+birth|birth\s*date|born(?:\s+on)?|birthday)\s*[:\-=]?\s*"
    r"(?P<date>(?:0?[1-9]|[12]\d|3[01])[/\-.](?:0?[1-9]|1[0-2])[/\-.]\d{2,4})\b",
    re.IGNORECASE,
)

DOB_CONTEXT_KEYWORDS = re.compile(
    r"\b(?:dob|d\.o\.b\.?|date\s+of\s+birth|birth\s*date|born|birthday|bday)\b",
    re.IGNORECASE,
)

# Address-related patterns (Indian & general street/building/PIN patterns)
_STREET_SUFFIXES = (
    r"(?:Road|Rd|Street|St|Lane|Ln|Avenue|Ave|Marg|Path|Cross|Main|Layout|"
    r"Nagar|Colony|Vihar|Enclave|Puram|Bazar|Bazaar|Park|Extension|Ext|"
    r"Sector|Phase|Block|Society|Residency|Apartments|Apts|Heights|Towers|Plaza|Chowk)"
)

_UNIT_PREFIXES = (
    r"(?:Flat|Apt|Apartment|House|H\.?\s*No\.?|Plot|Door|Room|Suite|Floor|Bldg|Building|Tower|Shop|Office)"
)

_STOP_NEXT_FIELD = (
    r"(?!\s*(?:Email|E-mail|Phone|Mobile|Tel|Contact|DOB|D\.O\.B|Date\s+of\s+Birth|"
    r"Name|Full\s+Name|Customer|Applicant|Employee|User)\s*[:\-])"
)

ADDRESS_LABELED_PATTERN = re.compile(
    r"\b(?:Address|Addr|Residence|Residential\s+Address|Mailing\s+Address|Home\s+Address|Permanent\s+Address|Current\s+Address)"
    r"\s*[:\-]\s*(?:(?!\b(?:Email|E-mail|Phone|Mobile|Tel|Contact|DOB|D\.O\.B|Date\s+of\s+Birth|Name|Full\s+Name|Customer|Applicant|Employee|User)\s*[:\-])[^\n;]){8,160}",
    re.IGNORECASE,
)

ADDRESS_STRUCTURED_PATTERN = re.compile(
    rf"(?:"
    rf"\b{_UNIT_PREFIXES}\s*(?:No\.?|#)?\s*[A-Za-z0-9/-]+(?:,\s*{_STOP_NEXT_FIELD}[^\n,]{{2,60}}){{1,4}}"
    rf"(?:\s*[-–,]?\s*[1-8]\d{{5}})?"
    rf"|"
    rf"\b\d{{1,5}}[A-Za-z]?(?:[/-]\d{{1,4}}[A-Za-z]?)?\s*,?\s+[A-Za-z0-9.\s]{{2,40}}\s+{_STREET_SUFFIXES}\b"
    rf"(?:,\s*{_STOP_NEXT_FIELD}[^\n,]{{2,50}}){{0,3}}(?:\s*[-–,]?\s*[1-8]\d{{5}})?"
    rf"|"
    rf"\b(?:Sector|Phase|Block)\s*[-–]?\s*[A-Za-z0-9]+\s*,\s*{_STOP_NEXT_FIELD}[^\n,]{{2,50}}(?:,\s*{_STOP_NEXT_FIELD}[^\n,]{{2,50}}){{0,2}}"
    rf"(?:\s*[-–,]?\s*[1-8]\d{{5}})?"
    rf")",
    re.IGNORECASE,
)

PIN_CODE_LABELED_PATTERN = re.compile(
    r"\b(?:PIN(?:\s*Code)?|Pincode|Postal\s*Code|Zip(?:\s*Code)?)\s*[:\-]?\s*(?:[1-8]\d{5}|\d{5}(?:-\d{4})?)\b",
    re.IGNORECASE,
)

PIN_CODE_CITY_SEPARATED_PATTERN = re.compile(
    r"\b(?P<city>[A-Z][a-zA-Z]{2,20}(?:\s+[A-Z][a-zA-Z]{2,20}){0,2})\s*[-–,]\s*(?P<pin>[1-8]\d{5})\b"
)

_NON_CITY_WORDS = {
    "order", "invoice", "ticket", "ref", "reference", "code", "account", "id",
    "number", "pin", "otp", "user", "page", "step", "item", "batch", "case",
    "file", "record", "id", "phone", "mobile", "fax", "ext", "po", "box",
}

KNOWN_CITIES_AND_REGIONS = (
    "Bengaluru", "Bangalore", "Mumbai", "New Delhi", "Delhi", "Chennai",
    "Hyderabad", "Pune", "Kolkata", "Ahmedabad", "Jaipur", "Surat", "Lucknow",
    "Kanpur", "Nagpur", "Indore", "Thane", "Bhopal", "Visakhapatnam", "Patna",
    "Vadodara", "Ghaziabad", "Ludhiana", "Agra", "Nashik", "Faridabad",
    "Meerut", "Rajkot", "Varanasi", "Srinagar", "Aurangabad", "Dhanbad",
    "Amritsar", "Navi Mumbai", "Allahabad", "Prayagraj", "Ranchi", "Howrah",
    "Coimbatore", "Jabalpur", "Gwalior", "Vijayawada", "Jodhpur", "Madurai",
    "Raipur", "Kota", "Guwahati", "Chandigarh", "Solapur", "Hubballi",
    "Mysuru", "Mysore", "Tiruchirappalli", "Bareilly", "Aligarh", "Tiruppur",
    "Gurugram", "Gurgaon", "Noida", "Greater Noida", "Kochi",
    "Thiruvananthapuram", "Bhubaneswar", "Dehradun", "Udaipur", "Shimla",
    "Mangaluru", "Mangalore", "Secunderabad", "Panaji", "Goa",
    "Maharashtra", "Karnataka", "Tamil Nadu", "Telangana", "Gujarat",
    "Rajasthan", "Uttar Pradesh", "West Bengal", "Kerala", "Haryana",
    "Punjab", "Madhya Pradesh", "Bihar", "Odisha", "Assam", "Uttarakhand",
    "Himachal Pradesh", "Jharkhand", "Chhattisgarh",
)

_CITY_ALTERNATION = "|".join(
    re.escape(city) for city in sorted(KNOWN_CITIES_AND_REGIONS, key=len, reverse=True)
)

KNOWN_CITY_PIN_PATTERN = re.compile(
    rf"\b(?P<city>{_CITY_ALTERNATION})\s*[-–,]?\s*(?P<pin>[1-8]\d{{5}})\b",
    re.IGNORECASE,
)

KNOWN_CITY_PATTERN = re.compile(
    rf"\b(?:{_CITY_ALTERNATION})\b",
    re.IGNORECASE,
)

# Local heuristic personal name detection (labeled, honorific, and conversational cues)
NAME_LABELED_PATTERN = re.compile(
    r"(?i:\b(?:Full\s+Name|Contact\s+Person|Applicant(?:\s+Name)?|Customer(?:\s+Name)?|"
    r"Employee(?:\s+Name)?|Patient(?:\s+Name)?|Candidate(?:\s+Name)?|Recipient|"
    r"User(?:\s+Name)?|Name|Signed\s+by|Regards)\s*[:\-]\s*)"
    r"(?P<name>[A-Z][a-z]{1,20}(?:\s+[A-Z][a-z]{1,20}){0,2})\b"
)

NAME_HONORIFIC_PATTERN = re.compile(
    r"(?i:\b(?:Mr\.?|Mrs\.?|Ms\.?|Miss|Dr\.?|Prof\.?|Shri|Smt\.?)\s+)"
    r"(?P<name>[A-Z][a-z]{1,20}(?:\s+[A-Z][a-z]{1,20}){0,2})\b"
)

NAME_GREETING_PATTERN = re.compile(
    r"(?i:\b(?:Dear|Hi|Hello)\s+)"
    r"(?P<name>[A-Z][a-z]{1,20}(?:\s+[A-Z][a-z]{1,20}){0,2})(?=\s*[,!.\n])"
)

NAME_CONVERSATIONAL_PATTERN = re.compile(
    r"(?i:\b(?:contact|reach|call|ask|email|message|ping|meet|assist|assigned\s+to|"
    r"my\s+name\s+is|this\s+is|i\s+am)\s+)"
    r"(?P<name>[A-Z][a-z]{1,20}(?:\s+[A-Z][a-z]{1,20}){0,2})\b"
)

_NON_NAME_WORDS = {
    "team", "all", "everyone", "anybody", "someone", "sir", "madam", "customer",
    "user", "support", "admin", "administrator", "helpdesk", "service", "hr",
    "sales", "billing", "office", "manager", "partner", "colleagues", "friends",
    "monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday",
    "january", "february", "march", "april", "may", "june", "july", "august",
    "september", "october", "november", "december", "road", "street", "sector",
    "flat", "block", "phase", "floor", "residency", "heights", "apartments",
    "india", "urgent", "kyc", "otp", "bank", "upi", "order", "invoice", "please",
    "today", "tomorrow", "yesterday", "jan", "feb", "mar", "apr", "jun", "jul",
    "aug", "sep", "sept", "oct", "nov", "dec", "example",
}
_NON_NAME_WORDS.update(city.lower() for city in KNOWN_CITIES_AND_REGIONS)


@dataclass(frozen=True)
class Detection:
    """Single detected personal data exposure span."""

    data_type: str
    label: str
    category: str
    severity: str
    matched_text: str
    masked_token: str
    start: int
    end: int
    context_note: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": self.data_type,
            "label": self.label,
            "category": self.category,
            "severity": self.severity,
            "matched_text": self.matched_text,
            "masked_token": self.masked_token,
            "start": self.start,
            "end": self.end,
            "context_note": self.context_note,
        }


def _has_dob_context(text: str, start: int, end: int) -> bool:
    """Check whether DOB-related keywords appear near a date match."""
    window_start = max(0, start - 35)
    window_end = min(len(text), end + 20)
    snippet = text[window_start:window_end]
    return bool(DOB_CONTEXT_KEYWORDS.search(snippet))


def _is_plausible_date(day: int, month: int, year: int) -> bool:
    """Validate calendar bounds for day, month, and plausible birth/document years."""
    if not (1 <= month <= 12 and 1 <= day <= 31 and 1900 <= year <= 2099):
        return False
    if month in {4, 6, 9, 11} and day > 30:
        return False
    if month == 2:
        is_leap = (year % 4 == 0 and year % 100 != 0) or (year % 400 == 0)
        if day > (29 if is_leap else 28):
            return False
    return True


def _detect_emails(text: str) -> list[Detection]:
    detections: list[Detection] = []
    for match in EMAIL_PATTERN.finditer(text):
        detections.append(
            Detection(
                data_type="email",
                label="Email Address",
                category="Digital Contact Identifier",
                severity="Medium",
                matched_text=match.group(0),
                masked_token="[EMAIL_REDACTED]",
                start=match.start(),
                end=match.end(),
                context_note="Direct email identifier matched via RFC-like local/domain pattern.",
            )
        )
    return detections


def _detect_indian_mobiles(text: str) -> list[Detection]:
    detections: list[Detection] = []
    for match in INDIAN_MOBILE_PATTERN.finditer(text):
        digits = re.sub(r"\D", "", match.group(0))
        if len(digits) < 10:
            continue
        detections.append(
            Detection(
                data_type="indian_mobile",
                label="Indian Mobile Number",
                category="Direct Contact & Auth Vector",
                severity="High",
                matched_text=match.group(0),
                masked_token="[PHONE_REDACTED]",
                start=match.start(),
                end=match.end(),
                context_note="10-digit Indian mobile pattern (6-9 start) with optional +91/0 prefix.",
            )
        )
    return detections


def _detect_dobs(text: str) -> list[Detection]:
    candidates: list[Detection] = []

    def add_dob_candidate(start: int, end: int, matched: str, context_forced: bool = False) -> None:
        has_ctx = context_forced or _has_dob_context(text, start, end)
        severity = "High" if has_ctx else "Medium"
        note = (
            "Explicit Date of Birth context detected alongside date pattern."
            if has_ctx
            else "Calendar date pattern that may represent a Date of Birth."
        )
        candidates.append(
            Detection(
                data_type="dob",
                label="Potential Date of Birth",
                category="Demographic Identifier",
                severity=severity,
                matched_text=matched,
                masked_token="[DOB_REDACTED]",
                start=start,
                end=end,
                context_note=note,
            )
        )

    for match in DOB_NUMERIC_DMY_PATTERN.finditer(text):
        day = int(match.group("day"))
        month = int(match.group("month"))
        year = int(match.group("year"))
        if _is_plausible_date(day, month, year):
            add_dob_candidate(match.start(), match.end(), match.group(0))

    for match in DOB_NUMERIC_YMD_PATTERN.finditer(text):
        day = int(match.group("day"))
        month = int(match.group("month"))
        year = int(match.group("year"))
        if _is_plausible_date(day, month, year):
            add_dob_candidate(match.start(), match.end(), match.group(0))

    for match in DOB_TEXT_DMY_PATTERN.finditer(text):
        day = int(match.group("day"))
        year = int(match.group("year"))
        if 1 <= day <= 31 and 1900 <= year <= 2099:
            add_dob_candidate(match.start(), match.end(), match.group(0))

    for match in DOB_TEXT_MDY_PATTERN.finditer(text):
        day = int(match.group("day"))
        year = int(match.group("year"))
        if 1 <= day <= 31 and 1900 <= year <= 2099:
            add_dob_candidate(match.start(), match.end(), match.group(0))

    for match in DOB_SHORT_CONTEXT_PATTERN.finditer(text):
        date_str = match.group("date")
        parts = re.split(r"[/\-.]", date_str)
        if len(parts) == 3:
            day_v, month_v, year_raw = int(parts[0]), int(parts[1]), int(parts[2])
            year_v = (1900 + year_raw if year_raw >= 30 else 2000 + year_raw) if year_raw < 100 else year_raw
            if not _is_plausible_date(day_v, month_v, year_v):
                continue
        date_span_start = match.start("date")
        date_span_end = match.end("date")
        add_dob_candidate(
            date_span_start,
            date_span_end,
            date_str,
            context_forced=True,
        )

    return _resolve_overlaps(candidates)


def _detect_addresses(text: str) -> list[Detection]:
    candidates: list[Detection] = []

    for match in ADDRESS_LABELED_PATTERN.finditer(text):
        full_text = match.group(0)
        # Mask only the address value after the label separator if present
        sep_match = re.search(r"[:\-]\s*", full_text)
        if sep_match:
            val_start = match.start() + sep_match.end()
            val_text = text[val_start:match.end()].rstrip(" ,.;")
            if len(val_text) >= 6:
                candidates.append(
                    Detection(
                        data_type="address",
                        label="Physical Address",
                        category="Location & Residence",
                        severity="High",
                        matched_text=val_text,
                        masked_token="[ADDRESS_REDACTED]",
                        start=val_start,
                        end=val_start + len(val_text),
                        context_note="Explicitly labeled residential or mailing address.",
                    )
                )

    for match in ADDRESS_STRUCTURED_PATTERN.finditer(text):
        matched_str = match.group(0).strip(" ,")
        if len(matched_str) < 8:
            continue
        start = match.start() + (len(match.group(0)) - len(match.group(0).lstrip(" ,")))
        end = start + len(matched_str)
        candidates.append(
            Detection(
                data_type="address",
                label="Physical Address",
                category="Location & Residence",
                severity="High",
                matched_text=matched_str,
                masked_token="[ADDRESS_REDACTED]",
                start=start,
                end=end,
                context_note="Structured street, apartment, sector, or locality address pattern.",
            )
        )

    for match in PIN_CODE_LABELED_PATTERN.finditer(text):
        candidates.append(
            Detection(
                data_type="address",
                label="Postal / PIN Code",
                category="Location & Residence",
                severity="Medium",
                matched_text=match.group(0),
                masked_token="[PIN_REDACTED]",
                start=match.start(),
                end=match.end(),
                context_note="Labeled 6-digit Indian PIN or postal code.",
            )
        )

    for match in PIN_CODE_CITY_SEPARATED_PATTERN.finditer(text):
        city_part = match.group("city").strip()
        if any(tok.lower() in _NON_CITY_WORDS for tok in city_part.split()):
            continue
        candidates.append(
            Detection(
                data_type="address",
                label="City & Postal Code",
                category="Location & Residence",
                severity="Medium",
                matched_text=match.group(0),
                masked_token="[LOCATION_REDACTED]",
                start=match.start(),
                end=match.end(),
                context_note="City paired with 6-digit Indian PIN code.",
            )
        )

    for match in KNOWN_CITY_PIN_PATTERN.finditer(text):
        candidates.append(
            Detection(
                data_type="address",
                label="City & Postal Code",
                category="Location & Residence",
                severity="Medium",
                matched_text=match.group(0),
                masked_token="[LOCATION_REDACTED]",
                start=match.start(),
                end=match.end(),
                context_note="Recognized city or region paired with 6-digit Indian PIN code.",
            )
        )

    for match in KNOWN_CITY_PATTERN.finditer(text):
        candidates.append(
            Detection(
                data_type="city_location",
                label="City / Region Location",
                category="Geographic Location",
                severity="Low",
                matched_text=match.group(0),
                masked_token="[LOCATION_REDACTED]",
                start=match.start(),
                end=match.end(),
                context_note="Recognized city or regional location detected locally.",
            )
        )

    return _resolve_overlaps(candidates)


def _is_valid_name_candidate(candidate: str) -> bool:
    """Filter out common nouns, days, months, and city names from heuristic name matches."""
    tokens = candidate.strip().split()
    if not tokens or len(tokens) > 3:
        return False
    if tokens[0].lower() in _NON_NAME_WORDS:
        return False
    if all(tok.lower() in _NON_NAME_WORDS for tok in tokens):
        return False
    # Trim trailing non-name cue words if multi-word? Reject if last token is a stopword
    if len(tokens) > 1 and tokens[-1].lower() in _NON_NAME_WORDS:
        return False
    return True


def _detect_person_names(text: str) -> list[Detection]:
    """Detect likely personal names using local labeled, honorific, and conversational heuristics."""
    candidates: list[Detection] = []
    patterns = (
        (NAME_LABELED_PATTERN, "Labeled personal name pattern detected."),
        (NAME_HONORIFIC_PATTERN, "Honorific title followed by capitalized personal name."),
        (NAME_GREETING_PATTERN, "Direct greeting addressed to a personal name."),
        (NAME_CONVERSATIONAL_PATTERN, "Conversational reference to a personal name."),
    )

    for pattern, note in patterns:
        for match in pattern.finditer(text):
            raw_name = match.group("name").strip()
            if not _is_valid_name_candidate(raw_name):
                continue
            word_count = len(raw_name.split())
            severity = "Medium" if word_count >= 2 else "Low"
            candidates.append(
                Detection(
                    data_type="person_name",
                    label="Personal Name (Heuristic)",
                    category="Personal Identity",
                    severity=severity,
                    matched_text=raw_name,
                    masked_token="[NAME_REDACTED]",
                    start=match.start("name"),
                    end=match.end("name"),
                    context_note=note,
                )
            )

    return _resolve_overlaps(candidates)


def normalize_manual_entities(manual_entities: list[str] | None) -> list[str]:
    """Validate and deduplicate optional user-selected sensitive entities."""
    if manual_entities is None:
        return []
    if not isinstance(manual_entities, list):
        raise ValueError("The 'manual_entities' field must be a list of strings.")

    cleaned_list: list[str] = []
    seen: set[str] = set()
    for raw in manual_entities:
        if not isinstance(raw, str):
            raise ValueError("Each manual entity must be a string.")
        item = raw.strip()
        if len(item) < 2:
            continue
        if len(item) > MAX_MANUAL_ENTITY_LENGTH:
            raise ValueError(
                f"Each manual entity must be {MAX_MANUAL_ENTITY_LENGTH} characters or fewer."
            )
        key = item.lower()
        if key not in seen:
            seen.add(key)
            cleaned_list.append(item)
            if len(cleaned_list) > MAX_MANUAL_ENTITIES:
                raise ValueError(
                    f"At most {MAX_MANUAL_ENTITIES} manual entities may be provided per scan."
                )
    return cleaned_list


def _detect_manual_entities(text: str, manual_entities: list[str]) -> list[Detection]:
    """Locate user-selected sensitive entities in text with clear manual labeling."""
    if not manual_entities:
        return []

    candidates: list[Detection] = []
    for entity in manual_entities:
        escaped = re.escape(entity)
        prefix = r"\b" if entity[0].isalnum() else ""
        suffix = r"\b" if entity[-1].isalnum() else ""
        pattern = re.compile(f"{prefix}{escaped}{suffix}", re.IGNORECASE)
        for match in pattern.finditer(text):
            candidates.append(
                Detection(
                    data_type="manual_entity",
                    label="User-Selected Sensitive Entity",
                    category="Manual Selection",
                    severity="Medium",
                    matched_text=match.group(0),
                    masked_token="[MANUAL_REDACTED]",
                    start=match.start(),
                    end=match.end(),
                    context_note="Explicitly marked for redaction via manual entity selection.",
                )
            )
    return _resolve_overlaps(candidates)


def _resolve_overlaps(detections: list[Detection]) -> list[Detection]:
    """Resolve overlapping spans by preferring higher severity, then longer span."""
    if not detections:
        return []

    ordered = sorted(
        detections,
        key=lambda item: (
            -SEVERITY_RANK[item.severity],
            -(item.end - item.start),
            item.start,
        ),
    )

    accepted: list[Detection] = []
    for candidate in ordered:
        overlaps = any(
            not (candidate.end <= existing.start or candidate.start >= existing.end)
            for existing in accepted
        )
        if not overlaps:
            accepted.append(candidate)

    return sorted(accepted, key=lambda item: item.start)


def score_to_risk_level(score: int) -> str:
    """Map a bounded 0-100 risk score to a human-readable risk level."""
    if score <= 0:
        return "Minimal"
    if score <= 25:
        return "Low"
    if score <= 55:
        return "Medium"
    if score <= 80:
        return "High"
    return "Critical"


def _calculate_risk_score(detections: list[Detection]) -> tuple[int, str, list[dict[str, Any]]]:
    """Compute a transparent 0-100 individual-detection score with breakdown.

    Detections are ordered by highest severity first per category so that
    scores are independent of text order, with every point accounted for.
    """
    if not detections:
        return 0, "Minimal", []

    breakdown: list[dict[str, Any]] = []
    type_counts: dict[str, int] = {}
    repeat_points_by_type: dict[str, int] = {}
    total_score = 0

    ordered_for_scoring = sorted(
        detections,
        key=lambda item: (-SEVERITY_RANK[item.severity], item.start),
    )

    for item in ordered_for_scoring:
        count = type_counts.get(item.data_type, 0) + 1
        type_counts[item.data_type] = count

        if count == 1:
            pts = SEVERITY_FIRST_POINTS[item.severity]
            total_score += pts
            breakdown.append(
                {
                    "label": item.label,
                    "type": item.data_type,
                    "severity": item.severity,
                    "matched_text": item.matched_text,
                    "points": pts,
                    "rule": f"First {item.data_type} ({item.severity})",
                    "reason": (
                        f"First {item.severity.lower()}-severity {item.data_type} exposure "
                        f"('{item.matched_text}') adds +{pts} pts."
                    ),
                }
            )
        else:
            already_added = repeat_points_by_type.get(item.data_type, 0)
            increment = min(
                SEVERITY_REPEAT_POINTS[item.severity],
                MAX_REPEAT_BONUS_PER_TYPE - already_added,
            )
            if increment > 0:
                repeat_points_by_type[item.data_type] = already_added + increment
                total_score += increment
                breakdown.append(
                    {
                        "label": f"Additional {item.label}",
                        "type": item.data_type,
                        "severity": item.severity,
                        "matched_text": item.matched_text,
                        "points": increment,
                        "rule": f"Repeat {item.data_type} #{count} (cap {MAX_REPEAT_BONUS_PER_TYPE})",
                        "reason": (
                            f"Occurrence #{count} ('{item.matched_text}') adds +{increment} pts "
                            f"under diminishing repeat weighting (max +{MAX_REPEAT_BONUS_PER_TYPE} per type)."
                        ),
                    }
                )
            else:
                breakdown.append(
                    {
                        "label": f"Additional {item.label} (Capped)",
                        "type": item.data_type,
                        "severity": item.severity,
                        "matched_text": item.matched_text,
                        "points": 0,
                        "rule": f"Repeat {item.data_type} #{count} (cap reached)",
                        "reason": (
                            f"Occurrence #{count} ('{item.matched_text}') adds +0 pts because "
                            f"the +{MAX_REPEAT_BONUS_PER_TYPE} repeat cap for {item.data_type} is reached."
                        ),
                    }
                )

    final_score = max(0, min(100, total_score))
    return final_score, score_to_risk_level(final_score), breakdown


def _build_masked_preview(text: str, detections: list[Detection]) -> str:
    """Replace all detected spans with redaction placeholders."""
    if not detections:
        return text

    parts: list[str] = []
    cursor = 0
    for item in sorted(detections, key=lambda d: d.start):
        if item.start < cursor:
            continue
        parts.append(text[cursor:item.start])
        parts.append(item.masked_token)
        cursor = item.end
    parts.append(text[cursor:])
    return "".join(parts)


def _generate_recommendations(detections: list[Detection]) -> list[dict[str, str]]:
    """Build actionable remediation recommendations based on detected categories."""
    if not detections:
        return [
            {
                "priority": "Low",
                "title": "No Supported PII Patterns Detected",
                "detail": (
                    "No email addresses, Indian mobile numbers, potential dates of birth, "
                    "or common address patterns were matched. Still review manually for "
                    "passwords, government IDs, or proprietary context before sharing."
                ),
            }
        ]

    detected_types = {item.data_type for item in detections}
    recommendations: list[dict[str, str]] = []

    if len(detected_types) >= 2:
        recommendations.append(
            {
                "priority": "High",
                "title": "Break Quasi-Identifier Linkage",
                "detail": (
                    "Multiple personal data categories appear together. Separate or redact "
                    "identifying fields before sending this text to external tools or AI prompts."
                ),
            }
        )

    if "indian_mobile" in detected_types:
        recommendations.append(
            {
                "priority": "High",
                "title": "Redact Indian Mobile Numbers",
                "detail": (
                    "Mobile numbers enable direct targeting, OTP-linked account lookup, and "
                    "social engineering. Replace numbers with [PHONE_REDACTED] or synthetic placeholders."
                ),
            }
        )

    if "address" in detected_types:
        recommendations.append(
            {
                "priority": "High",
                "title": "Remove Physical Address & PIN Details",
                "detail": (
                    "Street details and 6-digit PIN codes expose residential location. Generalize "
                    "to city/region level or use the masked safe preview."
                ),
            }
        )

    if "dob" in detected_types:
        has_high_dob = any(
            item.data_type == "dob" and item.severity == "High" for item in detections
        )
        recommendations.append(
            {
                "priority": "High" if has_high_dob else "Medium",
                "title": "Protect Date of Birth Information",
                "detail": (
                    "Dates of birth are frequently used in KYC and account recovery checks. "
                    "Strip exact birth dates or retain only broad age ranges if needed."
                ),
            }
        )

    if "email" in detected_types:
        recommendations.append(
            {
                "priority": "Medium",
                "title": "Mask Personal Email Addresses",
                "detail": (
                    "Replace personal or employee email addresses with generic role placeholders "
                    "(such as user@example.com or [EMAIL_REDACTED]) prior to external sharing."
                ),
            }
        )

    return recommendations


def _summarize_categories(detections: list[Detection]) -> list[dict[str, Any]]:
    """Aggregate findings by data type for dashboard summary cards."""
    grouped: dict[str, dict[str, Any]] = {}
    for item in detections:
        entry = grouped.get(item.data_type)
        if entry is None:
            grouped[item.data_type] = {
                "type": item.data_type,
                "label": item.label,
                "category": item.category,
                "count": 1,
                "max_severity": item.severity,
            }
        else:
            entry["count"] += 1
            if SEVERITY_RANK[item.severity] > SEVERITY_RANK[entry["max_severity"]]:
                entry["max_severity"] = item.severity
    return sorted(
        grouped.values(),
        key=lambda row: (-SEVERITY_RANK[row["max_severity"]], -row["count"], row["label"]),
    )


def analyze_text(
    text: str,
    manual_entities: list[str] | None = None,
) -> dict[str, Any]:
    """Run local privacy exposure detection, scoring, and masking in memory."""
    if not isinstance(text, str):
        raise ValueError("Input text must be a string.")

    cleaned = text.strip()
    if not cleaned:
        raise ValueError("Input text cannot be empty.")

    if len(text) > MAX_INPUT_LENGTH:
        raise ValueError(
            f"Input text exceeds the maximum allowed length of {MAX_INPUT_LENGTH:,} characters."
        )

    normalized_manual = normalize_manual_entities(manual_entities)

    raw_detections: list[Detection] = []
    raw_detections.extend(_detect_emails(text))
    raw_detections.extend(_detect_indian_mobiles(text))
    raw_detections.extend(_detect_dobs(text))
    raw_detections.extend(_detect_addresses(text))
    raw_detections.extend(_detect_person_names(text))
    raw_detections.extend(_detect_manual_entities(text, normalized_manual))

    detections = _resolve_overlaps(raw_detections)
    risk_score, risk_level, score_breakdown = _calculate_risk_score(detections)
    masked_preview = _build_masked_preview(text, detections)
    recommendations = _generate_recommendations(detections)
    category_breakdown = _summarize_categories(detections)

    high_count = sum(1 for item in detections if item.severity == "High")
    medium_count = sum(1 for item in detections if item.severity == "Medium")
    low_count = sum(1 for item in detections if item.severity == "Low")
    manual_count = sum(1 for item in detections if item.data_type == "manual_entity")

    return {
        "status": "success",
        "risk_score": risk_score,
        "risk_level": risk_level,
        "summary": {
            "total_findings": len(detections),
            "unique_types": len(category_breakdown),
            "high_severity_count": high_count,
            "medium_severity_count": medium_count,
            "low_severity_count": low_count,
            "manual_entity_count": manual_count,
            "input_length": len(text),
        },
        "findings": [item.to_dict() for item in detections],
        "category_breakdown": category_breakdown,
        "score_breakdown": score_breakdown,
        "recommendations": recommendations,
        "masked_preview": masked_preview,
        "storage_policy": "ephemeral_in_memory_only",
    }
