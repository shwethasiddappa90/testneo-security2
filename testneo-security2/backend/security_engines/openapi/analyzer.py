"""
TestNeo Security Track — Module 3: OpenAPI Security Rule Extractor

Analyzes OpenAPI / Swagger specification files (JSON or YAML) and:
  - Extracts security schemes and auth requirements
  - Detects unauthenticated public endpoints
  - Maps findings to OWASP API Security Top 10 (2023)
  - Generates a security score of 0–100

Usage:
    from backend.security_engines.openapi.analyzer import analyze_openapi
    result = analyze_openapi(spec_text, filename="api.yaml")
"""

import json
import re
from typing import Any, Optional

try:
    import yaml  # PyYAML
    YAML_AVAILABLE = True
except ImportError:
    YAML_AVAILABLE = False


# ---------------------------------------------------------------------------
# OWASP API Top 10 (2023) reference mapping
# ---------------------------------------------------------------------------

OWASP_REFS = {
    "MISSING_AUTH":            ("API1:2023", "Broken Object Level Authorization"),
    "MISSING_GLOBAL_SECURITY": ("API2:2023", "Broken Authentication"),
    "WEAK_AUTH":               ("API2:2023", "Broken Authentication"),
    "MISSING_RATE_LIMIT":      ("API4:2023", "Unrestricted Resource Consumption"),
    "PUBLIC_ADMIN_ENDPOINT":   ("API5:2023", "Broken Function Level Authorization"),
    "MISSING_HTTPS":           ("API8:2023", "Security Misconfiguration"),
    "MISSING_INPUT_VALIDATION":("API3:2023", "Broken Object Property Level Authorization"),
    "INFO_LEAKAGE":            ("API8:2023", "Security Misconfiguration"),
    "PERMISSIVE_CORS":         ("API8:2023", "Security Misconfiguration"),
}

SEVERITY_MAP = {
    "MISSING_AUTH":            "high",
    "MISSING_GLOBAL_SECURITY": "high",
    "WEAK_AUTH":               "medium",
    "MISSING_RATE_LIMIT":      "medium",
    "PUBLIC_ADMIN_ENDPOINT":   "critical",
    "MISSING_HTTPS":           "high",
    "MISSING_INPUT_VALIDATION":"low",
    "INFO_LEAKAGE":            "medium",
    "PERMISSIVE_CORS":         "high",
}

POINT_DEDUCTIONS = {
    "critical": 20,
    "high":     12,
    "medium":    6,
    "low":       2,
}

# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------

def _parse_spec(spec_text: str) -> dict:
    """Parse OpenAPI JSON or YAML spec. Returns parsed dict or raises ValueError."""
    spec_text = spec_text.strip()

    # Try JSON first
    if spec_text.startswith("{"):
        try:
            return json.loads(spec_text)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid JSON: {exc}") from exc

    # Try YAML
    if not YAML_AVAILABLE:
        raise RuntimeError("PyYAML is required for YAML OpenAPI specs. pip install pyyaml")
    try:
        result = yaml.safe_load(spec_text)
        if not isinstance(result, dict):
            raise ValueError("YAML did not parse to an object")
        return result
    except yaml.YAMLError as exc:
        raise ValueError(f"Invalid YAML: {exc}") from exc


# ---------------------------------------------------------------------------
# Core analyzer
# ---------------------------------------------------------------------------

def analyze_openapi(spec_text: str, filename: str = "spec.yaml") -> dict:
    """
    Analyze an OpenAPI specification for security issues.

    Returns:
        {
            "score": int,           # 0–100 (100 = perfect)
            "risk_level": str,      # low / medium / high / critical
            "spec_title": str,
            "spec_version": str,
            "issues": [...],
            "auth_schemes": [...],
            "total_issues": int,
            "endpoints_analyzed": int,
        }
    """
    spec = _parse_spec(spec_text)
    issues = []

    # Extract spec metadata
    info = spec.get("info", {})
    spec_title = info.get("title", filename)
    spec_version = info.get("version", "unknown")

    # Extract security schemes
    components = spec.get("components", spec.get("definitions", {}))
    security_schemes = (
        components.get("securitySchemes", {})
        or spec.get("securityDefinitions", {})
    )
    auth_scheme_names = list(security_schemes.keys())

    # Global security requirement
    global_security = spec.get("security", [])
    has_global_security = bool(global_security)

    if not has_global_security and not auth_scheme_names:
        issues.append(_make_issue(
            path="*",
            method="*",
            issue_code="MISSING_GLOBAL_SECURITY",
            description="No global security requirement defined. All endpoints are publicly accessible by default.",
        ))
    elif auth_scheme_names:
        for scheme_name, scheme_def in security_schemes.items():
            weak = _check_weak_auth(scheme_name, scheme_def)
            if weak:
                issues.append(_make_issue(
                    path=f"securitySchemes.{scheme_name}",
                    method="*",
                    issue_code="WEAK_AUTH",
                    description=weak,
                ))

    # Check server HTTPS
    servers = spec.get("servers", [])
    if servers:
        for server in servers:
            url = server.get("url", "")
            if url.startswith("http://") and not url.startswith("http://localhost"):
                issues.append(_make_issue(
                    path=server.get("url",""),
                    method="*",
                    issue_code="MISSING_HTTPS",
                    description=f"Server URL uses HTTP (not HTTPS): {url}",
                ))

    # Analyze endpoints
    paths = spec.get("paths", {})
    endpoints_analyzed = 0
    http_methods = {"get", "post", "put", "patch", "delete", "options", "head"}

    for path, path_item in paths.items():
        if not isinstance(path_item, dict):
            continue
        for method, operation in path_item.items():
            if method.lower() not in http_methods:
                continue
            if not isinstance(operation, dict):
                continue
            endpoints_analyzed += 1

            # Endpoint-level security (overrides global)
            op_security = operation.get("security")

            # Explicitly disabled auth (security: [])
            if op_security == []:
                issues.append(_make_issue(
                    path=path,
                    method=method.upper(),
                    issue_code="MISSING_AUTH",
                    description="Endpoint explicitly disables authentication.",
                ))
            elif op_security is None and not has_global_security:
                issues.append(_make_issue(
                    path=path,
                    method=method.upper(),
                    issue_code="MISSING_AUTH",
                    description="No authentication required and no global security policy.",
                ))

            # Admin endpoint exposed publicly
            if _is_admin_endpoint(path) and (op_security == [] or (op_security is None and not has_global_security)):
                issues.append(_make_issue(
                    path=path,
                    method=method.upper(),
                    issue_code="PUBLIC_ADMIN_ENDPOINT",
                    description=f"Admin endpoint is publicly accessible: {method.upper()} {path}",
                ))

            # Missing rate limit headers (check for x-ratelimit or throttle extensions)
            extensions = {k: v for k, v in operation.items() if k.startswith("x-")}
            has_rate_limit = any(
                "rate" in k.lower() or "throttle" in k.lower() or "limit" in k.lower()
                for k in extensions
            )
            if not has_rate_limit and method.lower() in ("post", "put", "patch"):
                issues.append(_make_issue(
                    path=path,
                    method=method.upper(),
                    issue_code="MISSING_RATE_LIMIT",
                    description="No rate limiting extension found on mutating endpoint.",
                ))

    # Calculate score
    score = _calculate_score(issues)
    risk_level = _score_to_risk(score)

    # Deduplicate issues (same path+method+code)
    issues = _dedup_issues(issues)

    return {
        "score": score,
        "risk_level": risk_level,
        "spec_title": spec_title,
        "spec_version": spec_version,
        "issues": issues,
        "auth_schemes": auth_scheme_names,
        "total_issues": len(issues),
        "endpoints_analyzed": endpoints_analyzed,
    }


# ---------------------------------------------------------------------------
# Helper functions
# ---------------------------------------------------------------------------

def _make_issue(path: str, method: str, issue_code: str, description: str) -> dict:
    owasp_id, owasp_name = OWASP_REFS.get(issue_code, ("", ""))
    return {
        "path": path,
        "method": method,
        "issue": description,
        "issue_code": issue_code,
        "severity": SEVERITY_MAP.get(issue_code, "medium"),
        "owasp_ref": f"{owasp_id} – {owasp_name}" if owasp_id else None,
    }


def _check_weak_auth(scheme_name: str, scheme_def: dict) -> Optional[str]:
    """Return a weakness description if auth scheme is weak, else None."""
    scheme_type = scheme_def.get("type", "").lower()
    scheme_in = scheme_def.get("in", "").lower()

    if scheme_type == "apikey" and scheme_in == "query":
        return (
            f"API key '{scheme_name}' passed in query string — keys in URLs "
            "are often logged and leaked."
        )
    if scheme_type == "http" and scheme_def.get("scheme", "").lower() == "basic":
        return (
            f"HTTP Basic Auth used for '{scheme_name}' — credentials sent "
            "base64-encoded, easily decoded if HTTPS is not enforced."
        )
    return None


def _is_admin_endpoint(path: str) -> bool:
    admin_keywords = ["admin", "management", "internal", "superuser", "root", "backstage"]
    path_lower = path.lower()
    return any(kw in path_lower for kw in admin_keywords)


def _calculate_score(issues: list[dict]) -> int:
    score = 100
    for issue in issues:
        deduction = POINT_DEDUCTIONS.get(issue["severity"], 5)
        score -= deduction
    return max(0, score)


def _score_to_risk(score: int) -> str:
    if score >= 80:
        return "low"
    elif score >= 60:
        return "medium"
    elif score >= 40:
        return "high"
    else:
        return "critical"


def _dedup_issues(issues: list[dict]) -> list[dict]:
    seen = set()
    unique = []
    for issue in issues:
        key = (issue["path"], issue["method"], issue["issue_code"])
        if key not in seen:
            seen.add(key)
            unique.append(issue)
    return unique
