"""
Blue Team Defensive Rule Generator — Sigma SIEM, ModSecurity WAF, and Nginx Hardening.

Translates SENTINEL scan or SAST/hardening findings into immediately deployable
defensive artifacts:
  - Sigma YAML detection rules (Splunk, Elastic, Microsoft Sentinel, QRadar)
  - ModSecurity / OWASP CRS blocking rules
  - Nginx security header & TLS hardening configuration snippets
"""

from __future__ import annotations

import re
import uuid
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

_CATEGORY_SIGMA_TEMPLATES: dict[str, dict[str, Any]] = {
    "sqli": {
        "title": "SENTINEL — Web Application SQL Injection Attempt",
        "mitre": ["attack.initial_access", "attack.t1190"],
        "level": "high",
        "keywords": [
            "UNION SELECT",
            "OR 1=1",
            "WAITFOR DELAY",
            "SLEEP(",
            "BENCHMARK(",
            "INFORMATION_SCHEMA",
            "EXTRACTVALUE(",
            "UPDATEXML(",
            "PG_SLEEP(",
            "' AND ",
            "' OR ",
            "'--",
        ],
        "modsec_rx": (
            r"(?i:(union\s+(all\s+)?select|or\s+1=1|sleep\(|benchmark\(|information_schema"
            r"|extractvalue\s*\(|updatexml\s*\(|pg_sleep\s*\(|'\s*(and|or)\s+[\w'(]))"
        ),
        "modsec_id": 950101,
    },
    "xss": {
        "title": "SENTINEL — Cross-Site Scripting (XSS) Probe",
        "mitre": ["attack.initial_access", "attack.t1190"],
        "level": "medium",
        "keywords": ["<script", "onerror=", "onload=", "javascript:", "document.cookie"],
        "modsec_rx": r"(?i:(<script|onerror\s*=|onload\s*=|javascript:))",
        "modsec_id": 950102,
    },
    "path_traversal": {
        "title": "SENTINEL — Path Traversal / Local File Inclusion Attempt",
        "mitre": ["attack.initial_access", "attack.t1190"],
        "level": "high",
        "keywords": ["../", "..%2f", "/etc/passwd", "win.ini", "php://filter"],
        "modsec_rx": r"(?i:(\.\./|\.\.%2f|/etc/passwd|win\.ini|php://))",
        "modsec_id": 950103,
    },
    "cmd_injection": {
        "title": "SENTINEL — OS Command Injection Attempt",
        "mitre": ["attack.execution", "attack.t1059"],
        "level": "critical",
        "keywords": [";id", "|whoami", "$(cat", "`id`", "/bin/sh", "cmd.exe"],
        "modsec_rx": r"(?i:(;\s*(id|whoami|cat|uname)|\|\s*(sh|bash|cmd)|\$\())",
        "modsec_id": 950104,
    },
    "ssrf": {
        "title": "SENTINEL — Server-Side Request Forgery (SSRF) Probe",
        "mitre": ["attack.discovery", "attack.t1552.005"],
        "level": "critical",
        "keywords": [
            "169.254.169.254",
            "metadata.google.internal",
            "100.100.100.200",
            "=http://127.",
            "=http://localhost",
            "=http://[::",
            "=http://0.0.0.0",
            "file://",
            "gopher://",
            "dict://",
        ],
        "modsec_rx": (
            r"(?i:(169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200|"
            r"(file|gopher|dict|ldap|jar)://|https?://(127\.|localhost\b|0\.0\.0\.0|\[::)))"
        ),
        "modsec_id": 950105,
    },
    "ssti": {
        "title": "SENTINEL — Server-Side Template Injection Probe",
        "mitre": ["attack.initial_access", "attack.t1190", "attack.execution", "attack.t1059"],
        "level": "high",
        "keywords": ["{{", "${", "<%=", "#{", "__globals__", "__class__", "__subclasses__", "__builtins__"],
        # Opening delimiters only: a closing-brace match needs a gap that is either
        # unbounded (backtracking) or bounded (bypassed by padding).
        "modsec_rx": r"(?i:(\{\{|\$\{|<%=|#\{|__(class|globals|builtins|subclasses|mro)__))",
        "modsec_id": 950107,
    },
    "open_redirect": {
        "title": "SENTINEL — Open Redirect to External Host",
        "mitre": ["attack.initial_access", "attack.t1566.002"],
        "level": "medium",
        "keywords": ["=http://", "=https://", "=//", "=/\\", "=\\\\"],
        # Rendered as a chained rule: the value test runs on ARGS, the name test on
        # MATCHED_VARS_NAMES. Both are linear and have no length cut-off.
        # OAuth redirect_uri/callback values are absolute: exclude your own IdP
        # callback hosts before switching this from log to deny.
        "modsec_rx": r"^\s*(?:https?:|//|/\\|\\)",
        "modsec_name_rx": r"(?i)(url|uri|next|redirect|return|dest|continue|goto|target|forward|callback)",
        "modsec_id": 950108,
    },
    "nosqli": {
        "title": "SENTINEL — NoSQL Operator Injection Attempt",
        "mitre": ["attack.initial_access", "attack.t1190"],
        "level": "high",
        "keywords": ["$ne", "$gt", "$gte", "$lt", "$lte", "$nin", "$regex", "$where", "$exists", "$expr"],
        "modsec_rx": r"(?i:(\$(ne|gt|gte|lt|lte|nin|regex|where|exists|expr)\b))",
        "modsec_id": 950109,
    },
    "crlf": {
        "title": "SENTINEL — CRLF / Response Header Injection Attempt",
        "mitre": ["attack.initial_access", "attack.t1190"],
        "level": "medium",
        # Raw access logs keep the request URI encoded, so the keywords are the
        # encoded forms (CR, LF and the UTF-8 sequences some stacks fold to them).
        "keywords": ["%0d", "%0a", "%e5%98%8a", "%e5%98%8d"],
        # ModSecurity decodes ARGS, so the rule looks for CR and LF themselves. The
        # pattern has to be valid both as PCRE and as Python re (the purple loop).
        "modsec_rx": r"[\r\n]",
        "modsec_id": 950110,
    },
    "xxe": {
        "title": "SENTINEL — XML External Entity Declaration",
        "mitre": ["attack.initial_access", "attack.t1190"],
        "level": "high",
        # XXE usually travels in a POST body, which access logs do not record:
        # the Sigma rule only covers XML passed in the query string. The WAF
        # rule reads the body.
        "keywords": ["<!ENTITY", "<!DOCTYPE", "xi:include"],
        # Any entity declaration: legitimate API bodies rarely declare one, and a
        # bounded gap before SYSTEM would be bypassed by padding.
        "modsec_rx": r"(?i:<!ENTITY\b|<xi:include\b)",
        "modsec_targets": "REQUEST_BODY|ARGS",
        "modsec_id": 950111,
    },
    "cors": {
        "title": "SENTINEL — Suspicious Cross-Origin API Credential Access",
        "mitre": ["attack.collection", "attack.t1185"],
        "level": "medium",
        "keywords": ["Origin: http://", "Access-Control-Allow-Credentials"],
        "modsec_rx": r"(?i:^https?://(?!trusted\.example\.com))",
        "modsec_id": 950106,
    },
}


_PERCENT_ESCAPE_RE = re.compile(r"%[0-9a-fA-F]{2}")


def sigma_keywords(template: dict[str, Any]) -> list[str]:
    """Each keyword as written and percent-encoded, with upper- and lower-case escapes.

    nginx and Apache log the request URI as the client sent it, so ``{{`` shows
    up as ``%7B%7B`` in a raw log. Sigma ``contains`` is case-insensitive on
    paper, but backends that compile it to a wildcard over a keyword field (the
    Elasticsearch Lucene backend does) match case-sensitively, and clients differ
    on ``%0D`` against ``%0d``: both spellings are listed.
    """
    seen: dict[str, None] = {}
    for keyword in template["keywords"]:
        for form in (
            keyword,
            quote(keyword, safe=""),
            quote(keyword, safe="=."),  # value encoded, separator not
            quote(keyword, safe="/:=."),
        ):
            seen.setdefault(form, None)
            if "%" in form:
                seen.setdefault(_PERCENT_ESCAPE_RE.sub(lambda m: m.group(0).upper(), form), None)
                seen.setdefault(_PERCENT_ESCAPE_RE.sub(lambda m: m.group(0).lower(), form), None)
    return list(seen)


def _classify_finding_key(finding: dict[str, Any]) -> str | None:
    blob = " ".join(str(finding.get(k) or "") for k in ("title", "type", "category", "cwe_id", "description")).lower()
    # NoSQL before SQL ("nosql" contains "sql"), CRLF and SSRF before command
    # injection (a "resource" or "source" is not "rce").
    if any(k in blob for k in ("nosql", "cwe-943")):
        return "nosqli"
    if any(k in blob for k in ("crlf", "response splitting", "header injection", "cwe-93", "cwe-113")):
        return "crlf"
    if any(k in blob for k in ("ssrf", "server-side request forgery", "cwe-918")):
        return "ssrf"
    if any(k in blob for k in ("xxe", "xml external entit", "cwe-611")):
        return "xxe"
    if any(k in blob for k in ("sql", "cwe-89")):
        return "sqli"
    if any(k in blob for k in ("xss", "cross-site scripting", "cwe-79")):
        return "xss"
    if any(k in blob for k in ("traversal", "lfi", "rfi", "cwe-22")):
        return "path_traversal"
    # Before the command-injection check: an SSTI that reached code execution is
    # still delivered (and detected) as a template payload.
    if any(k in blob for k in ("ssti", "template injection", "cwe-1336")):
        return "ssti"
    if any(k in blob for k in ("open redirect", "open_redirect", "cwe-601")):
        return "open_redirect"
    if any(k in blob for k in ("command injection", "cmd_injection", "cwe-78")) or re.search(r"\brce\b", blob):
        return "cmd_injection"
    if any(k in blob for k in ("cors", "cwe-942")):
        return "cors"
    return None


def _render_sigma_yaml(rule_key: str, template: dict[str, Any], target: str) -> str:
    today = datetime.now(UTC).strftime("%Y/%m/%d")
    rule_id = str(uuid.uuid5(uuid.NAMESPACE_DNS, f"sentinel.sigma.{rule_key}"))
    tags_yaml = "\n".join(f"    - {tag}" for tag in template["mitre"])
    # YAML single-quoted scalars escape a quote by doubling it.
    kw_yaml = "\n".join("            - '" + kw.replace("'", "''") + "'" for kw in sigma_keywords(template))
    return (
        f"title: {template['title']}\n"
        f"id: {rule_id}\n"
        f"status: stable\n"
        f"description: Auto-generated by SENTINEL Blue Team for target {target or 'web-app'}\n"
        f"author: SENTINEL Blue Team\n"
        f"date: {today}\n"
        f"tags:\n"
        f"{tags_yaml}\n"
        f"logsource:\n"
        f"    category: webserver\n"
        f"detection:\n"
        f"    selection:\n"
        f"        cs-uri-query|contains:\n"
        f"{kw_yaml}\n"
        f"    condition: selection\n"
        f"falsepositives:\n"
        f"    - Security scanners or authorized penetration tests\n"
        f"level: {template['level']}\n"
    )


SIGMA_STATUSES = frozenset({"stable", "test", "experimental", "deprecated", "unsupported"})
SIGMA_LEVELS = frozenset({"informational", "low", "medium", "high", "critical"})


def validate_sigma_rule(rule_yaml: str) -> list[str]:
    """Return the problems that would make a SIEM converter reject the rule (empty list: valid).

    Checks the parts of the Sigma specification every backend relies on: it
    parses, carries title/id/logsource/detection/level, the id is a UUID, the
    status and level are known values, ATT&CK tags are well formed, and every
    name in the condition is a selection defined under ``detection``.
    """
    import re as _re

    import yaml  # type: ignore[import-untyped]

    try:
        rule = yaml.safe_load(rule_yaml)
    except yaml.YAMLError as exc:
        return [f"not valid YAML: {exc}"]
    if not isinstance(rule, dict):
        return ["rule is not a mapping"]

    problems = [f"missing '{key}'" for key in ("title", "id", "logsource", "detection", "level") if key not in rule]
    if "id" in rule:
        try:
            uuid.UUID(str(rule["id"]))
        except ValueError:
            problems.append("id is not a UUID")
    if "status" in rule and rule["status"] not in SIGMA_STATUSES:
        problems.append(f"unknown status '{rule['status']}'")
    if "level" in rule and rule["level"] not in SIGMA_LEVELS:
        problems.append(f"unknown level '{rule['level']}'")
    for tag in rule.get("tags") or []:
        if not _re.fullmatch(r"[a-z0-9_-]+\.[a-z0-9_.-]+", str(tag)):
            problems.append(f"malformed tag '{tag}'")
    if isinstance(rule.get("logsource"), dict) and not rule["logsource"]:
        problems.append("empty logsource")

    detection = rule.get("detection")
    if isinstance(detection, dict):
        condition = detection.get("condition")
        if not condition:
            problems.append("detection has no condition")
        else:
            names = set(_re.findall(r"[A-Za-z_][A-Za-z0-9_*]*", str(condition))) - {"and", "or", "not", "of", "them"}
            names = {n for n in names if not n.isdigit() and n not in {"all", "1"}}
            for name in names:
                pattern = _re.compile("^" + _re.escape(name).replace("\\*", ".*") + "$")
                if not any(pattern.match(key) for key in detection if key != "condition"):
                    problems.append(f"condition refers to undefined selection '{name}'")
        for key, selection in detection.items():
            if key == "condition":
                continue
            if not selection:
                problems.append(f"selection '{key}' is empty")
    elif detection is not None:
        problems.append("detection is not a mapping")
    return problems


# ModSecurity accepts syslog severities only (EMERGENCY ... DEBUG, or 0-7);
# "HIGH" or "MEDIUM" make the whole rules file fail to load.
_MODSEC_SEVERITY = {"critical": "CRITICAL", "high": "ERROR", "medium": "WARNING", "low": "NOTICE"}


def _render_modsecurity_rule(rule_key: str, template: dict[str, Any]) -> str:
    severity = _MODSEC_SEVERITY.get(str(template["level"]).lower(), "WARNING")
    # ASCII message: some log pipelines mangle UTF-8 in audit-log fields.
    message = str(template["title"]).replace("—", "-").replace("'", "")
    actions = f"id:{template['modsec_id']},phase:2,deny,status:403,log,msg:'{message}',severity:'{severity}'"
    if template.get("modsec_name_rx"):
        return (
            f"# SENTINEL Blue Team WAF Rule ({rule_key.upper()})\n"
            f'SecRule ARGS "@rx {template["modsec_rx"]}" \\\n'
            f'    "{actions},chain"\n'
            f'    SecRule MATCHED_VARS_NAMES "@rx {template["modsec_name_rx"]}"\n'
        )
    targets = template.get("modsec_targets", "ARGS|ARGS_NAMES|REQUEST_URI")
    return (
        f"# SENTINEL Blue Team WAF Rule ({rule_key.upper()})\n"
        f'SecRule {targets} "@rx {template["modsec_rx"]}" \\\n'
        f'    "{actions}"\n'
    )


def _build_nginx_hardening_snippet(findings: list[dict[str, Any]]) -> str:
    blob = " ".join(f"{f.get('title', '')} {f.get('description', '')} {f.get('type', '')}" for f in findings).lower()
    lines = [
        "# SENTINEL Blue Team — Recommended Nginx Security Hardening",
        "server_tokens off;",
        'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;',
        'add_header X-Content-Type-Options "nosniff" always;',
        'add_header X-Frame-Options "DENY" always;',
        'add_header Referrer-Policy "strict-origin-when-cross-origin" always;',
        'add_header Permissions-Policy "geolocation=(), camera=(), microphone=()" always;',
        "add_header Content-Security-Policy \"default-src 'self'; object-src 'none'; frame-ancestors 'none';\" always;",
    ]
    if "cookie" in blob or "samesite" in blob:
        lines.append("proxy_cookie_flags ~ secure httponly samesite=lax;")
    if "trace" in blob or "method" in blob:
        lines.append("if ($request_method !~ ^(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS)$) { return 405; }")
    if "tls" in blob or "ssl" in blob:
        lines.append("ssl_protocols TLSv1.2 TLSv1.3;")
        lines.append("ssl_prefer_server_ciphers on;")
    return "\n".join(lines) + "\n"


def generate_defensive_rules(findings: list[dict[str, Any]], target: str = "") -> dict[str, Any]:
    """Generate Sigma SIEM rules, ModSecurity WAF rules, and Nginx hardening config from findings."""
    matched_keys: list[str] = []
    for f in findings:
        if not isinstance(f, dict):
            continue
        key = _classify_finding_key(f)
        if key and key not in matched_keys:
            matched_keys.append(key)

    # Always provide baseline rules if findings are purely header/config issues
    sigma_rules: list[dict[str, Any]] = []
    modsec_rules: list[str] = []
    for key in matched_keys:
        tpl = _CATEGORY_SIGMA_TEMPLATES[key]
        rule_yaml = _render_sigma_yaml(key, tpl, target)
        problems = validate_sigma_rule(rule_yaml)
        sigma_rules.append(
            {"category": key, "title": tpl["title"], "yaml": rule_yaml, "valid": not problems, "problems": problems}
        )
        modsec_rules.append(_render_modsecurity_rule(key, tpl))

    nginx_snippet = _build_nginx_hardening_snippet(findings)
    return {
        "target": target,
        "categories_covered": matched_keys,
        "sigma_rules": sigma_rules,
        "modsecurity_rules": "\n".join(modsec_rules),
        "nginx_hardening": nginx_snippet,
        "generated_at": datetime.now(UTC).isoformat(),
    }
