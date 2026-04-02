"""
TestNeo Security Track — Module 1: PII Detection Engine

Detects PII in text, PDFs, LLM responses, logs, test cases, and uploaded files.

Detected types:
  EMAIL, PHONE, AADHAAR, PAN, SSN, CREDIT_CARD, PASSPORT, IP_ADDRESS,
  JWT_TOKEN, API_TOKEN, DATE_OF_BIRTH, NAME_PATTERN

Usage:
    from backend.security_engines.pii.detector import detect_pii, extract_pdf_text
    result = detect_pii("Call me at 9876543210 or email john@example.com")
"""

import re
import hashlib
from typing import Optional


# ---------------------------------------------------------------------------
# PII Pattern Library
# ---------------------------------------------------------------------------

PII_PATTERNS = [
    {
        "id": "EMAIL",
        "pattern": r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,7}\b",
        "severity": "high",
        "description": "Email address",
    },
    {
        "id": "PHONE_IN",
        "pattern": r"(?<!\d)(\+91[\s\-]?)?[6-9]\d{9}(?!\d)",
        "severity": "high",
        "description": "Indian mobile phone number",
    },
    {
        "id": "PHONE_US",
        "pattern": r"(?<!\d)(\+1[\s\-]?)?\(?\d{3}\)?[\s\-]?\d{3}[\s\-]?\d{4}(?!\d)",
        "severity": "high",
        "description": "US phone number",
    },
    {
        "id": "AADHAAR",
        "pattern": r"\b[2-9]\d{3}[\s\-]?\d{4}[\s\-]?\d{4}\b",
        "severity": "critical",
        "description": "Aadhaar number (India)",
    },
    {
        "id": "PAN",
        "pattern": r"\b[A-Z]{5}[0-9]{4}[A-Z]\b",
        "severity": "critical",
        "description": "PAN card number (India)",
    },
    {
        "id": "SSN",
        "pattern": r"\b(?!000|666|9\d{2})\d{3}[\s\-](?!00)\d{2}[\s\-](?!0000)\d{4}\b",
        "severity": "critical",
        "description": "US Social Security Number",
    },
    {
        "id": "CREDIT_CARD",
        "pattern": (
            r"\b(?:4[0-9]{12}(?:[0-9]{3})?|"          # Visa
            r"5[1-5][0-9]{14}|"                        # Mastercard
            r"3[47][0-9]{13}|"                         # AMEX
            r"6(?:011|5[0-9]{2})[0-9]{12})\b"          # Discover
        ),
        "severity": "critical",
        "description": "Credit/Debit card number",
    },
    {
        "id": "PASSPORT",
        "pattern": r"\b[A-Z]{1,2}[0-9]{6,9}\b",
        "severity": "critical",
        "description": "Passport number",
    },
    {
        "id": "IP_ADDRESS",
        "pattern": (
            r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}"
            r"(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b"
        ),
        "severity": "medium",
        "description": "IPv4 address",
    },
    {
        "id": "JWT_TOKEN",
        "pattern": r"\beyJ[A-Za-z0-9\-_=]+\.[A-Za-z0-9\-_=]+\.?[A-Za-z0-9\-_.+/=]*\b",
        "severity": "critical",
        "description": "JSON Web Token",
    },
    {
        "id": "API_TOKEN",
        "pattern": r"\b(?:token|key|secret|api_key|apikey)\s*[:=]\s*['\"]?([A-Za-z0-9\-_\.]{20,})['\"]?",
        "severity": "high",
        "description": "Suspected API token / key",
        "group": 1,
    },
    {
        "id": "DATE_OF_BIRTH",
        "pattern": (
            r"\b(?:DOB|Date of Birth|born on|birth date)\s*[:\-]?\s*"
            r"(\d{1,2}[\/\-]\d{1,2}[\/\-]\d{2,4})\b"
        ),
        "severity": "medium",
        "description": "Date of birth",
        "group": 1,
    },
]

# ---------------------------------------------------------------------------
# Severity ranking
# ---------------------------------------------------------------------------

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def _max_severity(severities: list[str]) -> str:
    if not severities:
        return "none"
    return max(severities, key=lambda s: SEVERITY_ORDER.get(s, 0))


# ---------------------------------------------------------------------------
# Masking & hashing helpers
# ---------------------------------------------------------------------------

def _hash_value(value: str) -> str:
    """SHA-256 hex digest of a value."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _mask_email(value: str) -> str:
    try:
        local, domain = value.split("@", 1)
        return f"{local[0]}***@{domain}"
    except ValueError:
        return "***"


def _mask_generic(value: str) -> str:
    """Keep first 2 and last 2 chars, mask the rest."""
    if len(value) <= 4:
        return "****"
    return value[:2] + "*" * (len(value) - 4) + value[-2:]


def _mask_value(pii_type: str, value: str) -> str:
    if pii_type == "EMAIL":
        return _mask_email(value)
    elif pii_type in ("CREDIT_CARD", "SSN", "AADHAAR"):
        # Show last 4 digits only
        digits = re.sub(r"\D", "", value)
        return "*" * (len(digits) - 4) + digits[-4:]
    elif pii_type == "PAN":
        return value[:2] + "***" + value[-1]
    elif pii_type == "IP_ADDRESS":
        parts = value.split(".")
        return f"{parts[0]}.***.***.{parts[-1]}"
    else:
        return _mask_generic(value)


# ---------------------------------------------------------------------------
# Core detection function
# ---------------------------------------------------------------------------

def detect_pii(text: str) -> dict:
    """
    Scan text for PII patterns.

    Returns:
        {
            "found": bool,
            "types": ["EMAIL", "PHONE", ...],
            "severity": "high",
            "matches": [
                {
                    "type": "EMAIL",
                    "value": "john@example.com",
                    "masked": "j***@example.com",
                    "hash": "sha256..."
                }
            ]
        }
    """
    matches = []
    found_types = set()
    severities = []

    for rule in PII_PATTERNS:
        group_num = rule.get("group", 0)
        try:
            compiled = re.compile(rule["pattern"], re.IGNORECASE)
        except re.error:
            continue

        for m in compiled.finditer(text):
            raw_value = m.group(group_num) if group_num else m.group(0)
            raw_value = raw_value.strip()
            if not raw_value:
                continue

            matches.append({
                "type": rule["id"],
                "value": raw_value,
                "masked": _mask_value(rule["id"], raw_value),
                "hash": _hash_value(raw_value),
            })
            found_types.add(rule["id"])
            severities.append(rule["severity"])

    # Add overall severity based on count + types
    overall_severity = _max_severity(severities)
    if len(matches) >= 5 and overall_severity in ("medium", "low"):
        overall_severity = "high"
    if len(matches) >= 10:
        overall_severity = "critical"

    return {
        "found": len(matches) > 0,
        "types": sorted(found_types),
        "severity": overall_severity,
        "matches": matches,
    }


# ---------------------------------------------------------------------------
# PDF text extraction
# ---------------------------------------------------------------------------

def extract_pdf_text(file_bytes: bytes) -> str:
    """
    Extract all text from a PDF file using PyMuPDF.
    Returns concatenated text from all pages.
    """
    try:
        import fitz  # PyMuPDF
        doc = fitz.open(stream=file_bytes, filetype="pdf")
        pages_text = []
        for page in doc:
            pages_text.append(page.get_text())
        doc.close()
        return "\n".join(pages_text)
    except ImportError:
        raise RuntimeError(
            "PyMuPDF is required for PDF text extraction. "
            "Install it with: pip install PyMuPDF"
        )
    except Exception as exc:
        raise RuntimeError(f"Failed to extract PDF text: {exc}") from exc


# ---------------------------------------------------------------------------
# Severity scoring utility (used by API layer)
# ---------------------------------------------------------------------------

def determine_overall_severity(type_count: int, severities: list[str]) -> str:
    """
    Derive an overall severity score from individual finding severities.
    """
    base = _max_severity(severities)
    if type_count >= 3:
        # Escalate one level if many PII types found together
        escalation = {"low": "medium", "medium": "high", "high": "critical", "critical": "critical"}
        return escalation.get(base, base)
    return base
