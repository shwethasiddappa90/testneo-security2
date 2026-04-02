"""
TestNeo Security Track — Module 2: Secret Leakage Detection Engine

Scans code snippets, uploaded files, zip archives, and config files
for exposed secrets and credentials.

Detected types:
  OPENAI_KEY, ANTHROPIC_KEY, AWS_ACCESS_KEY, AWS_SECRET_KEY, STRIPE_KEY,
  GITHUB_TOKEN, GITLAB_TOKEN, PRIVATE_KEY_BLOCK, JWT_TOKEN,
  BEARER_TOKEN, DATABASE_URL, HARDCODED_PASSWORD, SENDGRID_KEY,
  GOOGLE_API_KEY, SLACK_TOKEN, TWILIO_KEY, HEROKU_TOKEN

Usage:
    from backend.security_engines.secrets.scanner import scan_secrets, scan_zip_repo
    result = scan_secrets('const key = "sk-abc123";', "auth.js")
"""

import re
import io
import os
import hashlib
import zipfile
from typing import Optional


# ---------------------------------------------------------------------------
# Secret Rule Library
# ---------------------------------------------------------------------------

SECRET_RULES = [
    {
        "id": "OPENAI_KEY",
        "pattern": r"sk-[A-Za-z0-9]{20,60}",
        "severity": "critical",
        "description": "OpenAI API key",
    },
    {
        "id": "ANTHROPIC_KEY",
        "pattern": r"sk-ant-[A-Za-z0-9\-]{20,60}",
        "severity": "critical",
        "description": "Anthropic/Claude API key",
    },
    {
        "id": "AWS_ACCESS_KEY",
        "pattern": r"AKIA[0-9A-Z]{16}",
        "severity": "critical",
        "description": "AWS Access Key ID",
    },
    {
        "id": "AWS_SECRET_KEY",
        "pattern": r"(?i)aws.{0,20}secret.{0,20}['\"]([A-Za-z0-9/+=]{40})['\"]",
        "severity": "critical",
        "description": "AWS Secret Access Key",
        "group": 1,
    },
    {
        "id": "STRIPE_SECRET_KEY",
        "pattern": r"sk_live_[A-Za-z0-9]{24,}",
        "severity": "critical",
        "description": "Stripe secret key (live)",
    },
    {
        "id": "STRIPE_TEST_KEY",
        "pattern": r"sk_test_[A-Za-z0-9]{24,}",
        "severity": "high",
        "description": "Stripe test key",
    },
    {
        "id": "GITHUB_TOKEN",
        "pattern": r"gh[pousr]_[A-Za-z0-9_]{36,}",
        "severity": "critical",
        "description": "GitHub personal access token",
    },
    {
        "id": "GITLAB_TOKEN",
        "pattern": r"glpat-[A-Za-z0-9\-_]{20,}",
        "severity": "critical",
        "description": "GitLab personal access token",
    },
    {
        "id": "PRIVATE_KEY_BLOCK",
        "pattern": r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----",
        "severity": "critical",
        "description": "PEM private key block",
    },
    {
        "id": "JWT_TOKEN",
        "pattern": r"eyJ[A-Za-z0-9\-_=]+\.[A-Za-z0-9\-_=]+\.?[A-Za-z0-9\-_.+/=]+",
        "severity": "high",
        "description": "JSON Web Token",
    },
    {
        "id": "BEARER_TOKEN",
        "pattern": r"(?i)bearer\s+([A-Za-z0-9\-._~+/]+=*)",
        "severity": "high",
        "description": "Bearer token in code/config",
        "group": 1,
    },
    {
        "id": "DATABASE_URL",
        "pattern": (
            r"(?i)(?:postgres(?:ql)?|mysql|mongodb|redis|sqlite)"
            r"://[^:\s]+:[^@\s]+@[^\s'\"]+"
        ),
        "severity": "critical",
        "description": "Database connection string with credentials",
    },
    {
        "id": "HARDCODED_PASSWORD",
        "pattern": (
            r"(?i)(?:password|passwd|pwd|secret)\s*[=:]\s*['\"]"
            r"([A-Za-z0-9!@#$%^&*(){}\[\]<>?/|~`\-_.]{6,})['\"]"
        ),
        "severity": "high",
        "description": "Hardcoded password or secret",
        "group": 1,
    },
    {
        "id": "SENDGRID_KEY",
        "pattern": r"SG\.[A-Za-z0-9\-_]{22}\.[A-Za-z0-9\-_]{43}",
        "severity": "critical",
        "description": "SendGrid API key",
    },
    {
        "id": "GOOGLE_API_KEY",
        "pattern": r"AIza[0-9A-Za-z\-_]{35}",
        "severity": "critical",
        "description": "Google API key",
    },
    {
        "id": "SLACK_TOKEN",
        "pattern": r"xox[baprs]-[0-9A-Za-z\-]+",
        "severity": "critical",
        "description": "Slack token",
    },
    {
        "id": "TWILIO_KEY",
        "pattern": r"SK[0-9a-fA-F]{32}",
        "severity": "critical",
        "description": "Twilio API key SID",
    },
    {
        "id": "HEROKU_TOKEN",
        "pattern": r"(?i)heroku.{0,20}['\"]([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})['\"]",
        "severity": "high",
        "description": "Heroku API token",
        "group": 1,
    },
]

# ---------------------------------------------------------------------------
# File extensions considered for scanning in repos
# ---------------------------------------------------------------------------

SCANNABLE_EXTENSIONS = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".go", ".java", ".rb", ".php",
    ".cs", ".cpp", ".c", ".h", ".sh", ".bash", ".zsh", ".env", ".cfg",
    ".config", ".ini", ".yaml", ".yml", ".json", ".toml", ".xml",
    ".properties", ".tf", ".tfvars", ".dockerfile", "dockerfile",
    ".gitignore", ".npmrc", ".gradle",
}

# Files that are almost always safe to skip
SKIP_PATTERNS = {
    "node_modules", ".git", "__pycache__", ".venv", "venv",
    "dist", "build", ".next", ".cache",
}


def _should_scan_file(filename: str) -> bool:
    base = os.path.basename(filename).lower()
    ext = os.path.splitext(filename)[1].lower()
    if any(skip in filename.replace("\\", "/").split("/") for skip in SKIP_PATTERNS):
        return False
    return ext in SCANNABLE_EXTENSIONS or base in {"dockerfile", ".env", ".envrc"}


# ---------------------------------------------------------------------------
# Masking & hashing
# ---------------------------------------------------------------------------

def _mask_secret(value: str) -> str:
    if len(value) <= 8:
        return "****"
    return value[:4] + "*" * (len(value) - 8) + value[-4:]


def _hash_value(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Core scanning functions
# ---------------------------------------------------------------------------

def scan_secrets(
    text: str,
    filename: str = "snippet.txt",
    line_offset: int = 0,
) -> list[dict]:
    """
    Scan a block of text for secret patterns.

    Args:
        text: Source code or config text
        filename: Filename for reporting (e.g. 'auth.js')
        line_offset: Line number offset when scanning a slice of a file

    Returns:
        List of findings:
        [
            {
                "file": "auth.js",
                "line": 45,
                "type": "OPENAI_KEY",
                "severity": "critical",
                "masked_value": "sk-****...",
                "rule_id": "OPENAI_KEY",
                "context": "...surrounding code...",
                "hash": "sha256..."
            }
        ]
    """
    findings = []
    lines = text.splitlines()

    for rule in SECRET_RULES:
        group_num = rule.get("group", 0)
        try:
            compiled = re.compile(rule["pattern"], re.MULTILINE)
        except re.error:
            continue

        for match in compiled.finditer(text):
            raw_value = match.group(group_num) if group_num else match.group(0)
            raw_value = raw_value.strip()
            if not raw_value:
                continue

            # Calculate line number
            line_num = text.count("\n", 0, match.start()) + 1 + line_offset

            # Build context (the line containing the match, truncated)
            line_idx = line_num - 1 - line_offset
            context = lines[line_idx].strip()[:120] if 0 <= line_idx < len(lines) else ""

            findings.append({
                "file": filename,
                "line": line_num,
                "type": rule["id"],
                "severity": rule["severity"],
                "masked_value": _mask_secret(raw_value),
                "rule_id": rule["id"],
                "context": context,
                "hash": _hash_value(raw_value),
            })

    return _deduplicate(findings)


def scan_zip_repo(zip_bytes: bytes) -> list[dict]:
    """
    Scan all scannable files inside a zip archive for secrets.

    Args:
        zip_bytes: Raw bytes of the zip archive

    Returns:
        Aggregated list of all secret findings across the repo
    """
    all_findings = []

    try:
        with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
            for entry in zf.infolist():
                if entry.is_dir():
                    continue
                filename = entry.filename
                if not _should_scan_file(filename):
                    continue

                try:
                    raw = zf.read(entry)
                    # Try to decode as UTF-8, skip binary files
                    text = raw.decode("utf-8", errors="ignore")
                    findings = scan_secrets(text, filename=filename)
                    all_findings.extend(findings)
                except Exception:
                    continue  # Skip unreadable files

    except zipfile.BadZipFile as exc:
        raise ValueError(f"Invalid zip archive: {exc}") from exc

    return all_findings


def get_highest_severity(findings: list[dict]) -> str:
    """Return the highest severity across a list of findings."""
    severity_rank = {"low": 1, "medium": 2, "high": 3, "critical": 4}
    if not findings:
        return "none"
    return max(findings, key=lambda f: severity_rank.get(f["severity"], 0))["severity"]


# ---------------------------------------------------------------------------
# De-duplication
# ---------------------------------------------------------------------------

def _deduplicate(findings: list[dict]) -> list[dict]:
    """Remove duplicate findings (same hash in the same file at the same line)."""
    seen = set()
    unique = []
    for f in findings:
        key = (f["file"], f["line"], f["hash"])
        if key not in seen:
            seen.add(key)
            unique.append(f)
    return unique
