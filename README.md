# PrivacyGuard AI

PrivacyGuard AI is a local-first Python Flask web application for detecting personal data exposure, evaluating contextual threat combinations, generating masked safe previews, and presenting transparent 0–100 privacy risk assessments.

All inspection runs **strictly in memory** — submitted text is never logged, written to disk, stored in a database, or sent to external AI APIs.

---

## Architecture

- **`app.py`**: Flask web server exposing `GET /`, `GET /health`, and `POST /analyze` (with `Cache-Control: no-store` headers and strict input validation).
- **`privacy_engine.py`**: Local regex detection engine for:
  - Email addresses (`Medium` severity)
  - Indian mobile numbers (`High` severity)
  - Potential Dates of Birth (`High` when accompanied by DOB context, `Medium` otherwise)
  - Common address & Indian PIN code patterns (`High` for physical addresses, `Medium` for standalone PIN/city-PIN patterns)
- **`context_analyzer.py`**: Context-aware risk layer built on `privacy_engine.py` that identifies combinations of personal details, evaluates three threat vectors (`Identity Profiling`, `Unwanted Contact`, `Targeted Phishing`) with explicit evidence, and performs a verified point-by-point score audit.
- **`privacy_remediator.py`**: Generates personalized recommendations prioritized into `Immediate`, `Recommended`, and `Optional` tiers based on detected PII and severity, and builds a meaning-preserving **Privacy-Safe Rewrite** (`safe_text` plus aligned before/after highlighting segments) without inventing replacement personal details.
- **`templates/index.html`, `static/css/style.css`, `static/js/script.js`**: Responsive cybersecurity UI (white, navy blue, subtle violet) displaying individual detections, point-by-point score audit, Contextual Risk Analysis, Privacy-Safe Rewrite (before-and-after highlighting + Copy Safe Text), Smart Recommendations, and scoring methodology.

---

## Transparent 0–100 Scoring Formula (No Double-Counting)

$$\text{Overall Risk (0–100)} = \min\bigl(100,\; \text{Individual Detection Score} + \text{Contextual Risk Score}\bigr)$$

### 1. Individual Detection Score (`0–100`)
Computed solely in `privacy_engine.py` (no combination bonus is added here):
- **First finding of a data type**: `High = +20`, `Medium = +12`, `Low = +6`
- **Repeat findings of the same type**: `High = +5`, `Medium = +3`, `Low = +2` (capped at `+10` repeat points per type)

### 2. Contextual Risk Score (`0–40`)
Computed in `context_analyzer.py` across three mutually exclusive, non-overlapping threat evaluators (each fires at most once per scan and only when real PII is detected):
- **Identity Profiling Exposure (`0–16`)**:
  - `+16` (`High`): DOB + Physical Address + Contact channel (Email or Indian Mobile)
  - `+10` (`Medium`/`High`): Any two of DOB, Physical Address, or Contact channel
  - `+5` (`Low`): DOB or Physical Address paired with explicit KYC/identity terms (`kyc`, `aadhaar`, `pan`, `passport`, `profile`, `resume`, etc.)
- **Unwanted Contact Exposure (`0–12`)**:
  - `+12` (`High`): Email + Indian Mobile + Physical Address
  - `+10` (`Medium`): Email + Indian Mobile (dual-channel reachability)
  - `+8` (`Low`/`Medium`): Physical Address + single contact channel
  - `+4` (`Low`): Single contact channel + explicit outreach/public-listing cues (`call me`, `whatsapp`, `resume`, `bio`, etc.)
- **Targeted Phishing Exposure (`0–12`)**:
  - `+12` (`High`): Contact channel + DOB + Physical Address + verified pretext terms (`otp`, `kyc`, `bank`, `upi`, `delivery`, `verify`, etc.)
  - `+10` (`High`): Contact channel + (DOB & Address without cues) **or** Contact channel + (DOB or Address) + pretext terms
  - `+7` (`Medium`): Contact channel + (DOB or Address) without pretext terms
  - `+5` (`Medium`): Contact channel + pretext terms without DOB/Address

### Risk Level Bands (`0–100`)
- `0`: **Minimal**
- `1–25`: **Low**
- `26–55`: **Medium**
- `56–80`: **High**
- `81–100`: **Critical**

---

## Known Limitations

1. **Regex-Based Pattern Scope**: Currently detects email addresses, 10-digit Indian mobile numbers, plausible date formats, and common address/PIN patterns. It does not perform full semantic Named Entity Recognition (NER) for standalone person names, Aadhaar/PAN checksum validation, or arbitrary API secrets.
2. **Conservative Date Matching**: Standalone calendar dates (e.g., invoice or event dates) without explicit DOB keywords may be flagged as `Potential Date of Birth` (`Medium` severity).
3. **Keyword Context Assumptions**: Contextual cue matching inspects explicit words in the text (e.g., `OTP`, `KYC`, `delivery`) and cannot determine real-world sender intent or external threat intelligence.
4. **Unstructured Addresses**: Heavily abbreviated or non-standard addresses lacking unit prefixes, street suffixes, address labels, or 6-digit PIN codes may not match.
5. **Local-Only Execution**: No external AI API calls are used; results depend purely on deterministic local rules.

---

## Installation & Running

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m unittest discover -s tests -v
python app.py
```

Open `http://127.0.0.1:5000` in your browser.
