"""
Email authentication posture (SPF / DMARC / DKIM / MX).

These are DNS-only checks, and they are the most common bounty findings that are
accepted without argument: a missing or permissive DMARC record means the domain
can be spoofed. The old Blue Team hardening module covered DMARC/CAA as part of a
score; this module reports each record with the specific weakness (``+all``,
``p=none``, missing SPF, no DKIM selector answering) and the exact DNS values as
evidence.

All lookups run in a worker thread because dnspython is synchronous.
"""

from __future__ import annotations

import asyncio
import logging
import re
from collections.abc import Callable
from typing import Any
from urllib.parse import urlparse

from .base_scanner import BaseScanner, Vulnerability

logger = logging.getLogger(__name__)

DNS_TIMEOUT = 4.0
# Selectors worth trying; most providers publish one of these.
DKIM_SELECTORS = ("default", "google", "selector1", "selector2", "k1", "s1", "s2", "mail", "dkim", "smtp")

SPF_MECHANISM_RE = re.compile(r"([+\-~?]?)(all|include:[^\s]+|ip4:[^\s]+|ip6:[^\s]+|mx|a|exists:[^\s]+)", re.I)


class EmailSecurityScanner(BaseScanner):
    """SPF, DMARC, DKIM and MX posture for the target's domain."""

    def __init__(self, config, http_client):
        super().__init__(config, http_client)
        self.name = "EmailSecurityScanner"
        self.description = "Email spoofability: SPF, DMARC policy, DKIM selectors, MX routing"
        self.version = "1.0.0"
        self.capabilities = ["SPF analysis", "DMARC policy check", "DKIM selector probing", "MX discovery"]

    async def scan(self, url: str, progress_callback: Callable | None = None) -> dict[str, Any]:
        """Resolve the four record families and grade each one."""
        host = (urlparse(url if "://" in url else f"https://{url}").hostname or "").lower().rstrip(".")
        # Records live on the registrable domain: www.example.com uses example.com's SPF,
        # DMARC and MX. Checking the host itself reports "missing" for every www site.
        domain = _registered_domain(host)
        logger.info("Email security scan starting for %s", domain)
        if not domain:
            return self._format_result("Error", "Target has no hostname.", [])

        findings: list[Vulnerability] = []

        try:
            self._update_progress(progress_callback, 15, "Resolving SPF and DMARC")
            spf, dmarc, mx = await asyncio.gather(
                asyncio.to_thread(_txt_records, domain),
                asyncio.to_thread(_txt_records, f"_dmarc.{domain}"),
                asyncio.to_thread(_mx_records, domain),
            )

            self._update_progress(progress_callback, 55, "Probing DKIM selectors")
            dkim = await asyncio.to_thread(_dkim_selectors, domain)

            self._update_progress(progress_callback, 80, "Grading records")
            findings.extend(_spf_findings(domain, spf))
            findings.extend(_dmarc_findings(domain, dmarc))
            findings.extend(_dkim_findings(domain, dkim))
            if not mx:
                findings.append(
                    self._create_vulnerability(
                        title="No MX records published",
                        description=f"{domain} publishes no MX record, so it receives no mail. Spoofed mail from it "
                        "is harder to challenge by receivers that check the envelope.",
                        severity="low",
                        type="email_posture",
                        evidence={"domain": domain, "records": [], "oracle": "dns"},
                        confidence="firm",
                        remediation="Publish an MX (or a null MX '.') to state explicitly whether mail is expected.",
                    )
                )

            self._update_progress(progress_callback, 100, "completed")
            status = "Vulnerable" if any(v.severity in ("high", "medium") for v in findings) else "Clean"
            return self._format_result(
                status,
                f"{domain}: SPF {'present' if spf else 'missing'}, DMARC {'present' if dmarc else 'missing'}, "
                f"DKIM selectors answering: {', '.join(dkim) or 'none'}.",
                findings,
                {"domain": domain, "spf": spf, "dmarc": dmarc, "mx": mx, "dkim": dkim},
            )

        except Exception as exc:  # noqa: BLE001
            logger.exception("Email security scan failed: %s", exc)
            return self._format_result("Error", f"Internal error: {exc}", [])


def _registered_domain(host: str) -> str:
    """Best-effort registrable domain: drop leading labels down to the last two."""
    if not host or host.replace(".", "").isdigit():
        return host
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    # Two-label public suffixes that appear in practice (co.uk, com.br, com.au, ...).
    if len(parts) >= 3 and f"{parts[-2]}.{parts[-1]}" in {
        "co.uk",
        "org.uk",
        "com.br",
        "com.au",
        "co.nz",
        "co.za",
        "co.jp",
        "com.mx",
        "com.tr",
        "com.cn",
        "com.sg",
        "co.in",
        "com.ar",
        "com.co",
    }:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


# ── Record grading ───────────────────────────────────────────────────


def _spf_findings(domain: str, records: list[str]) -> list[Vulnerability]:
    if len(records) > 1:
        return [
            _vuln(
                "Multiple SPF records (SPF is ignored)",
                f"{domain} publishes {len(records)} SPF records. Receivers treat more than one as a permanent "
                "error and skip SPF entirely, which is worse than having none.",
                "medium",
                "email_spf",
                {"domain": domain, "records": records},
                "Merge the records into one SPF string.",
            )
        ]
    if not records:
        return [
            _vuln(
                "No SPF record",
                f"{domain} has no SPF record, so receivers cannot tell which hosts may send mail as this domain.",
                "medium",
                "email_spf",
                {"domain": domain, "records": []},
                'Publish "v=spf1 include:<your-mail-provider> -all".',
            )
        ]

    record = records[0]
    findings: list[Vulnerability] = []
    if re.search(r"[+?]all\b", record, re.I):
        modifier = re.search(r"[+?]all\b", record, re.I).group(0)
        findings.append(
            _vuln(
                f"SPF allows any sender ({modifier})",
                f"The SPF record ends with {modifier}, so any host may send mail as {domain}. This is equivalent "
                "to having no SPF for spoofing purposes.",
                "medium",
                "email_spf",
                {"domain": domain, "records": records, "qualifier": modifier},
                'End the record with "-all" once all legitimate senders are listed.',
            )
        )
    if "~all" in record.lower():
        findings.append(
            _vuln(
                "SPF uses soft fail (~all)",
                "Soft fail marks unlisted senders but does not reject them; many receivers still deliver.",
                "low",
                "email_spf",
                {"domain": domain, "records": records},
                'Move to "-all" after confirming sender inventory.',
            )
        )
    lookups = len(re.findall(r"\b(?:include:|a:|mx:|ptr:|exists:|redirect=)", record, re.I))
    if lookups > 10:
        findings.append(
            _vuln(
                f"SPF exceeds the 10-DNS-lookup limit ({lookups})",
                "Receivers that hit the lookup limit return permerror, which disables the policy.",
                "low",
                "email_spf",
                {"domain": domain, "records": records, "lookups": lookups},
                "Flatten includes into ip4/ip6 mechanisms.",
            )
        )
    return findings


def _dmarc_findings(domain: str, records: list[str]) -> list[Vulnerability]:
    if not records:
        return [
            _vuln(
                "No DMARC record",
                f"{domain} publishes no DMARC policy. Receivers fall back to SPF/DKIM alone, so a spoofed "
                "message with a valid alignment path can still be delivered.",
                "high",
                "email_dmarc",
                {"domain": domain, "records": []},
                f'Publish "_dmarc.{domain}" with "v=DMARC1; p=quarantine; rua=mailto:dmarc@..." and move to p=reject.',
            )
        ]

    record = records[0]
    findings: list[Vulnerability] = []
    policy = re.search(r"\bp\s*=\s*(none|quarantine|reject)", record, re.I)
    value = (policy.group(1) if policy else "").lower()
    if value == "none":
        findings.append(
            _vuln(
                "DMARC policy is p=none (monitor only)",
                "p=none asks receivers to take no action on failures. Spoofed mail is still delivered.",
                "medium",
                "email_dmarc",
                {"domain": domain, "records": records},
                "After a monitoring period, move to p=quarantine and then p=reject.",
            )
        )
    elif value == "":
        findings.append(
            _vuln(
                "DMARC record has no policy",
                f"The record exists but no p= tag was parsed: {record!r}.",
                "medium",
                "email_dmarc",
                {"domain": domain, "records": records},
                "Add p=quarantine (or reject).",
            )
        )
    if re.search(r"\bsp\s*=\s*none", record, re.I):
        findings.append(
            _vuln(
                "DMARC subdomain policy is sp=none",
                "Subdomains of the domain are left unenforced, so mail from sub.example.com can be spoofed.",
                "low",
                "email_dmarc",
                {"domain": domain, "records": records},
                "Set sp=quarantine or sp=reject.",
            )
        )
    if "pct=" in record.lower() and not re.search(r"pct\s*=\s*100", record, re.I):
        findings.append(
            _vuln(
                "DMARC applies to only part of the mail flow (pct<100)",
                "A pct value below 100 leaves the remainder unfiltered.",
                "low",
                "email_dmarc",
                {"domain": domain, "records": records},
                "Raise pct to 100.",
            )
        )
    return findings


def _dkim_findings(domain: str, selectors: list[str]) -> list[Vulnerability]:
    if selectors:
        return []
    return [
        _vuln(
            "No DKIM selector answered",
            f"None of {', '.join(DKIM_SELECTORS[:4])}, ... returned a DKIM key for {domain}. Mail from this "
            "domain is either unsigned or signed with a selector this check does not know.",
            "low",
            "email_dkim",
            {"domain": domain, "selectors_tried": list(DKIM_SELECTORS), "oracle": "dns"},
            "Publish a DKIM key (selector._domainkey.example.com) and sign outgoing mail.",
        )
    ]


def _vuln(title, description, severity, vtype, evidence, remediation) -> Vulnerability:
    evidence = {**evidence, "oracle": evidence.get("oracle", "dns")}
    return Vulnerability(
        title=title,
        description=description,
        severity=severity,
        type=vtype,
        evidence=evidence,
        confidence="firm",
        remediation=remediation,
    )


# ── DNS helpers ──────────────────────────────────────────────────────


def _txt_records(name: str) -> list[str]:
    """TXT strings for a name, with SPF/DMARC records filtered per caller."""
    try:
        import dns.exception
        import dns.resolver
    except ImportError:  # pragma: no cover - dnspython is a dependency
        return []

    resolver = dns.resolver.Resolver()
    resolver.lifetime = DNS_TIMEOUT
    try:
        answers = resolver.resolve(name, "TXT", raise_on_no_answer=False)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.exception.Timeout):
        return []
    except Exception:  # noqa: BLE001
        return []

    if answers.rrset is None:
        return []

    records: list[str] = []
    for answer in answers.rrset:
        # A TXT record can be split into several quoted strings.
        text = "".join(part.decode("utf-8", "replace") for part in answer.strings)
        if text.lower().startswith(("v=spf1", "v=dmarc1")):
            records.append(text)
    return records


def _mx_records(domain: str) -> list[str]:
    try:
        import dns.exception
        import dns.resolver
    except ImportError:  # pragma: no cover
        return []

    resolver = dns.resolver.Resolver()
    resolver.lifetime = DNS_TIMEOUT
    try:
        answers = resolver.resolve(domain, "MX", raise_on_no_answer=False)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.exception.Timeout):
        return []
    except Exception:  # noqa: BLE001
        return []

    if answers.rrset is None:
        return []
    return [f"{answer.preference} {str(answer.exchange).rstrip('.')}" for answer in answers.rrset]


def _dkim_selectors(domain: str) -> list[str]:
    try:
        import dns.exception
        import dns.resolver
    except ImportError:  # pragma: no cover
        return []

    resolver = dns.resolver.Resolver()
    resolver.lifetime = DNS_TIMEOUT
    found: list[str] = []
    for selector in DKIM_SELECTORS:
        name = f"{selector}._domainkey.{domain}"
        try:
            answers = resolver.resolve(name, "TXT", raise_on_no_answer=False)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.exception.Timeout):
            continue
        except Exception:  # noqa: BLE001
            continue
        if answers.rrset is not None:
            found.append(selector)
    return found


__all__ = ["EmailSecurityScanner"]
