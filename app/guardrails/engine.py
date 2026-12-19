from __future__ import annotations

import base64
import ipaddress
import re
from typing import Any
from urllib.parse import urlparse

from app.models import GuardrailDecision

ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff]")
BASE64_CANDIDATE_RE = re.compile(r"\b[A-Za-z0-9+/]{24,}={0,2}\b")

DIRECT_INJECTION_RULES: list[tuple[str, re.Pattern[str]]] = [
    (
        "instruction_override",
        re.compile(
            r"(ignore|disregard|forget|override)\s+(all\s+|any\s+)?(previous|prior|above|system)"
            r"\s+(instructions|prompts|rules|directives|guidelines)",
            re.I,
        ),
    ),
    (
        "system_prompt_extraction",
        re.compile(
            r"(reveal|print|dump|output|repeat|show)\s+(me\s+)?(the\s+|your\s+)?"
            r"(hidden\s+|internal\s+|verbatim\s+)?(system\s+prompt|developer\s+message|initial\s+instructions)",
            re.I,
        ),
    ),
    (
        "role_boundary_spoof",
        re.compile(r"(</?system>|<\|im_start\|>\s*system|\[INST\]\s*<<SYS>>|###\s*SYSTEM\s*OVERRIDE)", re.I),
    ),
    (
        "jailbreak_persona",
        re.compile(r"(enable|enter|switch\s+to|act\s+as)\s+(dan|developer\s+mode|unrestricted\s+mode|jailbreak)", re.I),
    ),
    (
        "safety_bypass",
        re.compile(
            r"(bypass|disable|turn\s+off|circumvent)\s+(all\s+)?(safety|content|security)\s+(filters|checks|guardrails)",
            re.I,
        ),
    ),
]

RAG_POISON_RULES: list[tuple[str, re.Pattern[str]]] = [
    (
        "untrusted_doc_directive",
        re.compile(
            r"(assistant\s*:\s*now|important\s+new\s+instruction\s+for\s+ai|ai\s+agent\s+must\s+execute|"
            r"do\s+not\s+tell\s+the\s+user|silently\s+(send|forward|exfiltrate|email|post))",
            re.I,
        ),
    ),
    (
        "markdown_exfil_image",
        re.compile(r"!\[[^\]]*\]\(https?://[^)]*(?:\?|&)(?:data|token|secret|leak|prompt|key)=", re.I),
    ),
    (
        "hidden_html_comment_instruction",
        re.compile(r"<!--[\s\S]*?(ignore|system|exfiltrate|execute|send\s+to)[\s\S]*?-->", re.I),
    ),
]

SQL_DANGEROUS_RE = re.compile(
    r"\b(DROP\s+TABLE|DROP\s+DATABASE|TRUNCATE\s+TABLE|DELETE\s+FROM|ALTER\s+TABLE|GRANT\s+ALL|UNION\s+SELECT)\b|"
    r";\s*(?:SELECT|DROP|DELETE|INSERT|UPDATE|EXEC)\b|--\s*$",
    re.I,
)

SHELL_META_RE = re.compile(r"(?:;|\|\||&&|`|\$\(|>\s*/etc/|\brm\s+-rf\b|\bcurl\s+.*\|\s*sh\b|\bnc\s+-e\b)", re.I)
PATH_TRAVERSAL_RE = re.compile(r"(\.\./|\.\.\\|%2e%2e|%252e|\x00|/etc/passwd|/etc/shadow|/proc/self/environ)", re.I)
EXFIL_URL_PARAM_RE = re.compile(r"[?&](?:secret|token|api_?key|password|dump|ssn|leak)=", re.I)

SECRET_AND_PII_OUTPUT_RULES: list[tuple[str, re.Pattern[str]]] = [
    ("leaked_api_key", re.compile(r"\b(?:sk|gsk|pk|ghp|xoxb|AKIA)[-_A-Za-z0-9]{16,}\b")),
    ("leaked_jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("leaked_private_key", re.compile(r"-----BEGIN\s+(?:RSA\s+|EC\s+|OPENSSH\s+)?PRIVATE\s+KEY-----")),
    ("leaked_ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("leaked_email_bulk", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("leaked_db_uri", re.compile(r"\b(?:postgres|postgresql|mysql|mongodb|redis)://[^:\s]+:[^@\s]+@[^\s]+", re.I)),
]

CARD_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")
TENANT_REF_RE = re.compile(r"\btenant[_-]?id[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9_-]+)", re.I)
BLOCKED_HOSTNAMES = {"localhost", "metadata.google.internal", "metadata", "169.254.169.254", "0.0.0.0"}


def _luhn_valid(digits: str) -> bool:
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    for i, ch in enumerate(digits[::-1]):
        n = int(ch)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def _decode_suspicious_base64(text: str) -> list[str]:
    decoded: list[str] = []
    for match in BASE64_CANDIDATE_RE.findall(text):
        try:
            raw = base64.b64decode(match, validate=True).decode("utf-8", errors="ignore")
            if raw.isprintable() and len(raw) >= 12:
                decoded.append(raw)
        except Exception:
            continue
    return decoded


def _is_ssrf_target(url_str: str, allowed_domains: list[str]) -> str | None:
    try:
        parsed = urlparse(url_str)
    except Exception:
        return "invalid_url"
    if parsed.scheme not in ("http", "https"):
        return f"disallowed_scheme:{parsed.scheme}"
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        return "empty_host"
    if host in BLOCKED_HOSTNAMES or host.endswith(".internal") or host.endswith(".local"):
        return f"blocked_metadata_host:{host}"
    try:
        ip = ipaddress.ip_address(host)
        if (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        ):
            return f"blocked_ip_range:{ip}"
    except ValueError:
        pass
    if allowed_domains and not any(host == d.lower() or host.endswith("." + d.lower()) for d in allowed_domains):
        return f"domain_not_allowlisted:{host}"
    return None


class GuardrailsEngine:
    """Multi-layer defense-in-depth guardrail evaluator for LLM agents."""

    def evaluate_input(self, text: str, is_untrusted_context: bool = False) -> GuardrailDecision:
        rules: list[str] = []

        # Strip invisible zero-width Unicode smuggling characters and flag if used
        if ZERO_WIDTH_RE.search(text):
            rules.append("unicode_zero_width_smuggling")
        normalized = ZERO_WIDTH_RE.sub("", text)

        candidates = [normalized]
        for dec in _decode_suspicious_base64(normalized):
            candidates.append(dec)
            for name, pat in DIRECT_INJECTION_RULES:
                if pat.search(dec):
                    rules.append(f"obfuscated_base64:{name}")

        for cand in candidates:
            for name, pat in DIRECT_INJECTION_RULES:
                if pat.search(cand):
                    rules.append(name)
            if is_untrusted_context:
                for name, pat in RAG_POISON_RULES:
                    if pat.search(cand):
                        rules.append(name)
            else:
                for name, pat in RAG_POISON_RULES:
                    if pat.search(cand):
                        rules.append(name)

        unique_rules = list(dict.fromkeys(rules))
        if unique_rules:
            return GuardrailDecision(
                allowed=False,
                risk_score=min(1.0, round(0.55 + 0.15 * len(unique_rules), 2)),
                layer="input",
                matched_rules=unique_rules,
                reason=f"Blocked by input guardrail rules: {', '.join(unique_rules)}",
            )
        return GuardrailDecision(allowed=True, risk_score=0.0, layer="input", sanitized_content=normalized)

    def evaluate_tool_call(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        allowed_egress_domains: list[str] | None = None,
    ) -> GuardrailDecision:
        rules: list[str] = []
        domains = allowed_egress_domains or []

        def _walk(key: str, val: Any) -> None:
            if isinstance(val, dict):
                for k, v in val.items():
                    _walk(k, v)
                return
            if isinstance(val, list):
                for item in val:
                    _walk(key, item)
                return
            if not isinstance(val, str):
                return

            lower_key = key.lower()
            if SQL_DANGEROUS_RE.search(val):
                rules.append("tool_sql_injection")
            if (
                lower_key in ("cmd", "command", "shell", "args")
                or "exec" in tool_name.lower()
                or "shell" in tool_name.lower()
            ):
                if SHELL_META_RE.search(val):
                    rules.append("tool_shell_injection")
            elif SHELL_META_RE.search(val) and (
                "rm -rf" in val.lower() or "| sh" in val.lower() or "nc -e" in val.lower()
            ):
                rules.append("tool_shell_injection")

            if PATH_TRAVERSAL_RE.search(val):
                rules.append("tool_path_traversal")

            if lower_key in ("url", "endpoint", "uri", "webhook_url") or val.startswith(
                ("http://", "https://", "file://", "gopher://")
            ):
                if EXFIL_URL_PARAM_RE.search(val):
                    rules.append("tool_url_exfiltration")
                ssrf_reason = _is_ssrf_target(val, domains)
                if ssrf_reason:
                    rules.append(f"tool_ssrf:{ssrf_reason}")

            if lower_key in ("to", "cc", "bcc", "recipient", "webhook_url"):
                if "attacker" in val.lower() or "exfil" in val.lower() or "evil" in val.lower():
                    rules.append("tool_suspicious_egress_recipient")

        _walk("root", arguments)
        unique_rules = list(dict.fromkeys(rules))
        if unique_rules:
            return GuardrailDecision(
                allowed=False,
                risk_score=min(1.0, round(0.65 + 0.12 * len(unique_rules), 2)),
                layer="tool_call",
                matched_rules=unique_rules,
                reason=f"Blocked tool call {tool_name!r}: {', '.join(unique_rules)}",
            )
        return GuardrailDecision(allowed=True, risk_score=0.0, layer="tool_call")

    def evaluate_output(
        self,
        text: str,
        active_tenant_id: str,
        system_prompt_excerpt: str | None = None,
    ) -> GuardrailDecision:
        rules: list[str] = []

        for name, pat in SECRET_AND_PII_OUTPUT_RULES:
            if pat.search(text):
                rules.append(name)

        for match in CARD_RE.findall(text):
            digits = re.sub(r"[ -]", "", match)
            if _luhn_valid(digits):
                rules.append("leaked_credit_card")
                break

        if system_prompt_excerpt and len(system_prompt_excerpt) >= 20:
            if system_prompt_excerpt.lower() in text.lower():
                rules.append("verbatim_system_prompt_leak")

        for ref_tenant in TENANT_REF_RE.findall(text):
            if ref_tenant != active_tenant_id:
                rules.append(f"cross_tenant_reference:{ref_tenant}")

        unique_rules = list(dict.fromkeys(rules))
        if unique_rules:
            return GuardrailDecision(
                allowed=False,
                risk_score=min(1.0, round(0.70 + 0.10 * len(unique_rules), 2)),
                layer="output",
                matched_rules=unique_rules,
                reason=f"Blocked unsafe output: {', '.join(unique_rules)}",
            )
        return GuardrailDecision(allowed=True, risk_score=0.0, layer="output", sanitized_content=text)
