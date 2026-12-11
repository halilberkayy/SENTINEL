"""
Autonomous Corporate Security Assessment Playbook Engine.

Defines structured, multi-stage sequential assessment scenarios ("Playbooks")
for real-world corporate security operations:
  - 4 Defensive / Posture Playbooks (free, no license required)
  - 4 Authorized Full Pentest Playbooks (Ed25519 offensive license enforced)

Each playbook executes its stages strictly in order, enforces scope-locking and
Ed25519 licensing upfront, runs automated post-scan Blue Team enrichment
(Hardening, False-Positive Critic, Sigma/ModSecurity/Nginx rule generation,
SHA-256 Evidence Vault storage), and exposes a reproducible CLI command.
"""

from __future__ import annotations

import asyncio
import logging
import time
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from .config import Config
from .exceptions import LicenseError, ScannerException
from .finding_critic import evaluate_and_correlate_findings
from .scanner_engine import MODULE_REGISTRY, ScannerEngine
from .security.licensing import LicenseManager, filter_offensive_modules, get_license_manager

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class PlaybookStage:
    """One sequential phase inside an autonomous assessment playbook."""

    id: str
    name: str
    description: str
    modules: tuple[str, ...]
    run_hardening: bool = False
    run_kev_match: bool = False


@dataclass(frozen=True)
class AssessmentPlaybook:
    """Complete corporate assessment scenario definition."""

    id: str
    name: str
    scenario: str
    audience: str
    description: str
    estimated_time: str
    stages: tuple[PlaybookStage, ...]
    tags: tuple[str, ...] = ()
    auto_critic: bool = True
    auto_rules: bool = True
    auto_vault: bool = True

    @property
    def all_modules(self) -> list[str]:
        seen: list[str] = []
        for stage in self.stages:
            for mid in stage.modules:
                if mid not in seen:
                    seen.append(mid)
        return seen

    @property
    def offensive_modules(self) -> list[str]:
        return filter_offensive_modules(self.all_modules)

    @property
    def requires_license(self) -> bool:
        return len(self.offensive_modules) > 0

    @property
    def tier(self) -> str:
        return "offensive" if self.requires_license else "defensive"

    def cli_command(self, target_url: str = "https://target.company.com") -> str:
        return f"sentinel-playbook run {self.id} -u {target_url}"

    def to_dict(self, is_licensed: bool = False) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "scenario": self.scenario,
            "audience": self.audience,
            "description": self.description,
            "estimated_time": self.estimated_time,
            "tier": self.tier,
            "requires_license": self.requires_license,
            "locked": self.requires_license and not is_licensed,
            "tags": list(self.tags),
            "module_count": len(self.all_modules),
            "offensive_module_count": len(self.offensive_modules),
            "cli_command": self.cli_command(),
            "stages": [
                {
                    "id": s.id,
                    "name": s.name,
                    "description": s.description,
                    "modules": list(s.modules),
                    "run_hardening": s.run_hardening,
                    "run_kev_match": s.run_kev_match,
                }
                for s in self.stages
            ],
        }


# ── 8 Corporate Assessment Playbooks ─────────────────────────────────

CORPORATE_PLAYBOOKS: dict[str, AssessmentPlaybook] = {
    # ── DEFENSIVE / FREE PLAYBOOKS ───────────────────────────────────
    "corporate_perimeter_audit": AssessmentPlaybook(
        id="corporate_perimeter_audit",
        name="Corporate External Perimeter Audit",
        scenario="External Attack Surface & Hardening",
        audience="SOC / Blue Team / DevSecOps",
        description=(
            "Non-intrusive corporate perimeter assessment: external fingerprinting, HTTP security posture, "
            "cloud & JS secret exposure, 2026 AI/cloud endpoints, active hardening, and CISA KEV 2026 matching."
        ),
        estimated_time="4–8 min",
        tags=("defensive", "perimeter", "hardening", "kev-2026"),
        stages=(
            PlaybookStage(
                id="recon",
                name="Stage 1 · External Recon & WAF",
                description="Fingerprint target stack, subdomains, and WAF presence.",
                modules=("recon_scanner", "subdomain_scanner", "waf_detector"),
            ),
            PlaybookStage(
                id="posture",
                name="Stage 2 · HTTP Posture & Policy",
                description="Audit security headers, CORS, misconfigurations, robots.txt, and security.txt.",
                modules=("headers_scanner", "cors_scanner", "misconfig", "robots_scanner", "security_txt_scanner"),
            ),
            PlaybookStage(
                id="cloud_secrets",
                name="Stage 3 · Cloud, JS Secrets & Supply Chain",
                description="Inspect exposed cloud buckets, client-side secrets, and third-party dependencies.",
                modules=("cloud_scanner", "js_secrets_scanner", "dependency_scanner", "supply_chain_scanner"),
            ),
            PlaybookStage(
                id="modern_hardening",
                name="Stage 4 · 2026 AI/Cloud Surface & Hardening",
                description="Check exposed LLM/observability endpoints, TLS/SRI/CAA hardening, and KEV 2026 advisories.",
                modules=("ai_surface_scanner",),
                run_hardening=True,
                run_kev_match=True,
            ),
        ),
    ),
    "ai_llm_cloud_audit": AssessmentPlaybook(
        id="ai_llm_cloud_audit",
        name="2026 AI/LLM, MCP & Cloud-Native Audit",
        scenario="GenAI & Modern Cloud Surface",
        audience="AI Security / Platform Engineering",
        description=(
            "Passive audit tailored for 2025/2026 AI and cloud-native deployments: unauthenticated LLM/Ollama/MCP "
            "gateways, Prometheus/Actuator/pprof exposure, cloud storage leaks, and OWASP LLM Top 10 posture."
        ),
        estimated_time="3–6 min",
        tags=("defensive", "ai-llm", "owasp-llm", "cloud-native"),
        stages=(
            PlaybookStage(
                id="ai_surface",
                name="Stage 1 · AI/LLM & MCP Exposure",
                description="Detect unauthenticated LLM inference, MCP, and observability endpoints.",
                modules=("recon_scanner", "ai_surface_scanner", "cloud_scanner"),
            ),
            PlaybookStage(
                id="secrets_cors",
                name="Stage 2 · Secrets, CORS & Isolation",
                description="Inspect JS bundles for leaked API keys, CORS policies, and cross-origin isolation.",
                modules=("js_secrets_scanner", "cors_scanner", "headers_scanner", "misconfig"),
            ),
            PlaybookStage(
                id="resilience",
                name="Stage 3 · Logging, Exceptions & Hardening",
                description="Check error handling posture, logging hygiene, and TLS/SRI hardening.",
                modules=("logging_scanner", "exception_scanner"),
                run_hardening=True,
            ),
        ),
    ),
    "compliance_owasp_baseline": AssessmentPlaybook(
        id="compliance_owasp_baseline",
        name="OWASP 2025/2026 & Compliance Pre-Audit",
        scenario="ISO 27001 / KVKK / PCI-DSS Readiness",
        audience="GRC / Compliance / AppSec",
        description=(
            "Non-destructive compliance baseline covering security headers, policy disclosures, CSRF/CORS, "
            "supply chain, logging/exception posture, plus auto-generated SIEM/WAF/Nginx remediation packs."
        ),
        estimated_time="4–7 min",
        tags=("defensive", "compliance", "owasp-2025", "sarif"),
        stages=(
            PlaybookStage(
                id="policy_headers",
                name="Stage 1 · Headers, CSRF & Policy Files",
                description="Verify mandatory OWASP headers, CSRF controls, CORS, and RFC 9116 security.txt.",
                modules=("headers_scanner", "cors_scanner", "csrf_scanner", "security_txt_scanner", "robots_scanner"),
            ),
            PlaybookStage(
                id="supply_logging",
                name="Stage 2 · Misconfig, Supply Chain & Logging",
                description="Check configuration leaks, dependency risks, logging, and exception handling.",
                modules=(
                    "misconfig",
                    "dependency_scanner",
                    "supply_chain_scanner",
                    "logging_scanner",
                    "exception_scanner",
                ),
            ),
            PlaybookStage(
                id="hardening_pack",
                name="Stage 3 · Active Hardening & Rule Pack",
                description="Run full TLS/DNS/SRI hardening and generate Sigma, ModSecurity, and Nginx configs.",
                modules=("ai_surface_scanner",),
                run_hardening=True,
                run_kev_match=True,
            ),
        ),
    ),
    "api_posture_review": AssessmentPlaybook(
        id="api_posture_review",
        name="Enterprise REST & GraphQL API Review (Passive)",
        scenario="API Governance & Token Hygiene",
        audience="Backend / API Security",
        description=(
            "Safe, non-intrusive API security review inspecting GraphQL schemas, JWT configuration, "
            "CORS/open-redirect posture, JS client secrets, and hardening headers."
        ),
        estimated_time="3–6 min",
        tags=("defensive", "api", "graphql", "jwt"),
        stages=(
            PlaybookStage(
                id="api_recon",
                name="Stage 1 · API, GraphQL & JWT Inspection",
                description="Discover API metadata, GraphQL introspection, and JWT token hygiene.",
                modules=("recon_scanner", "graphql_scanner", "jwt_scanner"),
            ),
            PlaybookStage(
                id="api_controls",
                name="Stage 2 · CORS, Redirects & Client Secrets",
                description="Audit cross-origin rules, open redirects, headers, and exposed client credentials.",
                modules=("cors_scanner", "open_redirect", "js_secrets_scanner", "headers_scanner"),
                run_hardening=True,
            ),
        ),
    ),
    # ── LICENSED AUTHORIZED PENTEST PLAYBOOKS (PRO) ──────────────────
    "corporate_web_pentest": AssessmentPlaybook(
        id="corporate_web_pentest",
        name="Corporate Web Application Full Pentest",
        scenario="Authorized OWASP Top 10 Assessment",
        audience="Licensed Penetration Testers",
        description=(
            "End-to-end authorized web application assessment: recon, authentication & access control, "
            "active posture probes, full injection verification (SQLi, XSS, SSRF, LFI, SSTI, XXE), "
            "automated Critic deduplication, and Blue Team rule handoff."
        ),
        estimated_time="15–30 min",
        tags=("licensed", "pentest", "owasp-top10", "web"),
        stages=(
            PlaybookStage(
                id="recon_phase",
                name="Stage 1 · Recon, Subdomains & WAF",
                description="Map target technology stack, subdomains, WAF, and baseline headers.",
                modules=("recon_scanner", "subdomain_scanner", "waf_detector", "headers_scanner"),
            ),
            PlaybookStage(
                id="auth_access",
                name="Stage 2 · Auth, Access Control & Active Posture",
                description="Test authentication flows, broken access control, JWT, and live posture probes.",
                modules=("auth_scanner", "broken_access_control", "jwt_scanner", "active_posture_scanner"),
            ),
            PlaybookStage(
                id="injection_phase",
                name="Stage 3 · Active Injection & Server Checks",
                description="Run scope-locked SQLi, XSS, SSRF, LFI/RFI, SSTI, and XXE verification modules.",
                modules=(
                    "sqli_scanner",
                    "xss_scanner",
                    "ssrf_scanner",
                    "lfi_scanner",
                    "ssti_scanner",
                    "xxe_scanner",
                    "nosqli_scanner",
                    "crlf_scanner",
                ),
                run_hardening=True,
                run_kev_match=True,
            ),
        ),
    ),
    "api_microservices_pentest": AssessmentPlaybook(
        id="api_microservices_pentest",
        name="Enterprise API & Microservices Pentest",
        scenario="Authorized REST / GraphQL / gRPC / WS Pentest",
        audience="Licensed Penetration Testers",
        description=(
            "Deep authorized API assessment covering REST, GraphQL, gRPC, WebSockets, mobile APIs, "
            "rate limiting, race conditions, broken object access control, and server-side injection."
        ),
        estimated_time="12–25 min",
        tags=("licensed", "pentest", "api", "microservices"),
        stages=(
            PlaybookStage(
                id="api_discovery",
                name="Stage 1 · API, GraphQL & Auth Discovery",
                description="Enumerate API endpoints, GraphQL schemas, JWT handling, and auth controls.",
                modules=("api_scanner", "graphql_scanner", "jwt_scanner", "auth_scanner"),
            ),
            PlaybookStage(
                id="api_logic",
                name="Stage 2 · Access Control, Rate Limit & Race",
                description="Assess broken access control, rate-limit enforcement, race conditions, and CORS.",
                modules=("broken_access_control", "rate_limit_scanner", "race_condition", "cors_scanner"),
            ),
            PlaybookStage(
                id="api_active",
                name="Stage 3 · Injection, gRPC, WS & Mobile APIs",
                description="Test SQLi, SSRF, gRPC, WebSocket, and mobile API attack surfaces.",
                modules=(
                    "sqli_scanner",
                    "ssrf_scanner",
                    "nosqli_scanner",
                    "mass_assignment",
                    "grpc_scanner",
                    "websocket_scanner",
                    "mobile_api_scanner",
                ),
                run_hardening=True,
            ),
        ),
    ),
    "infra_network_edge_pentest": AssessmentPlaybook(
        id="infra_network_edge_pentest",
        name="Server, Edge & 3rd-Party Toolchain Pentest",
        scenario="Authorized Infrastructure & Edge Assessment",
        audience="Licensed Red Team / Infra Auditors",
        description=(
            "Sequential infrastructure and edge assessment chaining port/protocol discovery with installed "
            "3rd-party industry tools (Nmap, Nuclei, FFuf, Nikto) plus CISA KEV 2026 advisory correlation."
        ),
        estimated_time="15–35 min",
        tags=("licensed", "infrastructure", "nmap", "nuclei", "ffuf"),
        stages=(
            PlaybookStage(
                id="network_ports",
                name="Stage 1 · Port, Service & Protocol Discovery",
                description="Identify open TCP ports, network services, and TLS/protocol weaknesses.",
                modules=("port_scanner", "nmap_scanner", "protocol_scanner", "request_smuggling"),
            ),
            PlaybookStage(
                id="third_party_active",
                name="Stage 2 · Nuclei, FFuf, Nikto & Directories",
                description="Run installed Nuclei templates, auto-calibrated FFuf fuzzing, Nikto, and directory checks.",
                modules=("nuclei_scanner", "ffuf_scanner", "nikto_scanner", "directory_scanner"),
            ),
            PlaybookStage(
                id="edge_hardening",
                name="Stage 3 · Edge Posture, Hardening & KEV 2026",
                description="Verify AI/cloud exposure, full TLS/DNS hardening, and 2025/2026 CISA KEV matches.",
                modules=("ai_surface_scanner", "headers_scanner", "misconfig"),
                run_hardening=True,
                run_kev_match=True,
            ),
        ),
    ),
    "bounty_recon_to_report": AssessmentPlaybook(
        id="bounty_recon_to_report",
        name="Bug Bounty: Recon to Report",
        scenario="End-to-End Bounty Engagement",
        audience="Bug Bounty Hunters",
        description=(
            "The order a bounty actually runs in: cheap discovery first (DNS, takeover, email posture), "
            "then injection on the surfaces discovery found, then the client-side and config classes that "
            "pay without needing a second account, and finally the OOB checks (blind XSS, SSRF)."
        ),
        estimated_time="20–45 min",
        tags=("licensed", "bounty", "end-to-end"),
        stages=(
            PlaybookStage(
                id="surface",
                name="Stage 1 · Surface, Takeover & Email",
                description="Subdomains, dangling CNAMEs, SPF/DMARC/DKIM, WAF and headers.",
                modules=(
                    "recon_scanner",
                    "subdomain_scanner",
                    "subdomain_takeover",
                    "email_security",
                    "waf_detector",
                    "headers_scanner",
                ),
            ),
            PlaybookStage(
                id="injection",
                name="Stage 2 · Injection on Discovered Inputs",
                description="SQLi, NoSQLi, XSS, SSTI, LFI, SSRF, CRLF across query/form/JSON/header/cookie.",
                modules=(
                    "sqli_scanner",
                    "nosqli_scanner",
                    "xss_scanner",
                    "ssti_scanner",
                    "lfi_scanner",
                    "ssrf_scanner",
                    "crlf_scanner",
                ),
            ),
            PlaybookStage(
                id="logic",
                name="Stage 3 · Access, OAuth & Cache",
                description="IDOR candidates, OAuth config, mass assignment, cache poisoning, CSRF/CORS.",
                modules=(
                    "idor_scanner",
                    "oauth_scanner",
                    "mass_assignment",
                    "cache_poisoning",
                    "csrf_scanner",
                    "cors_scanner",
                ),
                run_hardening=True,
            ),
            PlaybookStage(
                id="oob",
                name="Stage 4 · Out-of-Band Checks",
                description="Blind XSS and blind XXE via callback; skipped cleanly when no OOB host is set.",
                modules=("blind_xss", "xxe_scanner", "request_smuggling"),
                run_hardening=True,
                run_kev_match=True,
            ),
        ),
    ),
    "fintech_ecommerce_pentest": AssessmentPlaybook(
        id="fintech_ecommerce_pentest",
        name="FinTech & E-Commerce Critical Assessment",
        scenario="High-Assurance Auth, Race & Payment Security",
        audience="Licensed Senior Pentesters",
        description=(
            "High-assurance assessment for payment, banking, and e-commerce portals: session/cookie hardening, "
            "credential policy, TOCTOU race conditions, access control, injection, and deserialization."
        ),
        estimated_time="18–35 min",
        tags=("licensed", "fintech", "ecommerce", "race-condition"),
        stages=(
            PlaybookStage(
                id="perimeter_session",
                name="Stage 1 · Perimeter, CSRF & Active Posture",
                description="Audit headers, CORS, CSRF, cookies, HTTP methods, and error handling.",
                modules=("recon_scanner", "headers_scanner", "cors_scanner", "csrf_scanner", "active_posture_scanner"),
            ),
            PlaybookStage(
                id="auth_race",
                name="Stage 2 · Auth, Lockout, Race & Access Control",
                description="Test auth hardening, credential policies, TOCTOU race conditions, and access control.",
                modules=(
                    "auth_scanner",
                    "credential_scanner",
                    "race_condition",
                    "broken_access_control",
                    "rate_limit_scanner",
                ),
            ),
            PlaybookStage(
                id="deep_server",
                name="Stage 3 · Injection & Deserialization",
                description="Test SQLi, XSS, SSRF, and insecure deserialization with full evidence vaulting.",
                modules=("sqli_scanner", "xss_scanner", "ssrf_scanner", "deserialization", "mass_assignment"),
                run_hardening=True,
                run_kev_match=True,
            ),
        ),
    ),
}


def list_playbooks(license_manager: LicenseManager | None = None) -> list[dict[str, Any]]:
    """Return all corporate playbooks with live license lock status."""
    mgr = license_manager or get_license_manager()
    is_licensed = bool(mgr.get_status().get("licensed"))
    return [pb.to_dict(is_licensed=is_licensed) for pb in CORPORATE_PLAYBOOKS.values()]


def get_playbook(playbook_id: str) -> AssessmentPlaybook | None:
    """Lookup a corporate playbook by ID."""
    return CORPORATE_PLAYBOOKS.get(playbook_id)


@dataclass
class PlaybookRunState:
    """Tracks live stage-by-stage state for an autonomous playbook execution."""

    run_id: str
    playbook_id: str
    playbook_name: str
    target_url: str
    status: str = "starting"  # starting, running, completed, failed
    started_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())
    completed_at: str | None = None
    duration_seconds: float = 0.0
    stages: list[dict[str, Any]] = field(default_factory=list)
    total_vulnerabilities: int = 0
    critic_summary: dict[str, Any] | None = None
    hardening_score: int | None = None
    hardening_grade: str | None = None
    kev_matches: int = 0
    evidence_id: str | None = None
    defensive_rules: dict[str, Any] | None = None
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "playbook_id": self.playbook_id,
            "playbook_name": self.playbook_name,
            "target_url": self.target_url,
            "status": self.status,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "duration_seconds": self.duration_seconds,
            "stages": self.stages,
            "total_vulnerabilities": self.total_vulnerabilities,
            "critic_summary": self.critic_summary,
            "hardening_score": self.hardening_score,
            "hardening_grade": self.hardening_grade,
            "kev_matches": self.kev_matches,
            "evidence_id": self.evidence_id,
            "defensive_rules": self.defensive_rules,
            "error": self.error,
        }


EventCallback = Callable[[dict[str, Any]], Awaitable[None] | None]


class PlaybookRunner:
    """Executes an AssessmentPlaybook autonomously stage-by-stage with full licensing & Blue Team enrichment."""

    def __init__(
        self,
        config: Config | None = None,
        license_manager: LicenseManager | None = None,
        engine_factory: Callable[[Config, LicenseManager], ScannerEngine] | None = None,
    ) -> None:
        self.config = config or Config()
        self.license_manager = license_manager or get_license_manager()
        self._engine_factory = engine_factory or (lambda cfg, lm: ScannerEngine(cfg, license_manager=lm))

    async def _emit(self, callback: EventCallback | None, payload: dict[str, Any]) -> None:
        if callback is None:
            return
        res = callback(payload)
        if asyncio.iscoroutine(res):
            await res

    async def run(
        self,
        playbook_id: str,
        target_url: str,
        event_callback: EventCallback | None = None,
        run_id: str | None = None,
        scope_domains: list[str] | None = None,
    ) -> dict[str, Any]:
        """Run all stages of `playbook_id` sequentially against `target_url`."""
        playbook = get_playbook(playbook_id)
        if playbook is None:
            raise ScannerException(f"Unknown playbook: {playbook_id}")

        url = target_url.strip()
        if not url.startswith(("http://", "https://")):
            url = f"https://{url}"

        # Validate every module exists in registry
        unknown = [m for m in playbook.all_modules if m not in MODULE_REGISTRY]
        if unknown:
            raise ScannerException(f"Playbook '{playbook_id}' references unknown modules: {', '.join(unknown)}")

        # Fail-fast Ed25519 license enforcement BEFORE starting Stage 1
        self.license_manager.require_offensive_license(playbook.all_modules, target_url=url)

        rid = run_id or f"pb_{uuid.uuid4().hex[:8]}"
        t0 = time.monotonic()
        state = PlaybookRunState(
            run_id=rid,
            playbook_id=playbook.id,
            playbook_name=playbook.name,
            target_url=url,
            status="running",
            stages=[
                {
                    "id": s.id,
                    "name": s.name,
                    "modules": list(s.modules),
                    "status": "pending",
                    "findings_count": 0,
                    "duration_seconds": 0.0,
                }
                for s in playbook.stages
            ],
        )

        await self._emit(event_callback, {"type": "playbook_start", "run_id": rid, "state": state.to_dict()})

        all_module_results: list[dict[str, Any]] = []
        all_findings: list[dict[str, Any]] = []
        observed_banners: list[str] = []

        try:
            for idx, stage in enumerate(playbook.stages):
                stage_t0 = time.monotonic()
                state.stages[idx]["status"] = "running"
                await self._emit(
                    event_callback,
                    {
                        "type": "playbook_stage_start",
                        "run_id": rid,
                        "stage_index": idx,
                        "stage": state.stages[idx],
                    },
                )

                stage_findings: list[dict[str, Any]] = []
                if stage.modules:
                    engine = self._engine_factory(self.config, self.license_manager)
                    if scope_domains:
                        engine.scope_domains = list(scope_domains)
                    raw_results = await engine.scan_target(url, module_names=list(stage.modules))
                    for r in raw_results:
                        vulns = list(getattr(r, "vulnerabilities", []) or [])
                        for v in vulns:
                            if isinstance(v, dict):
                                item = dict(v)
                                item.setdefault("module", r.module_name)
                                stage_findings.append(item)
                                all_findings.append(item)
                        ev = getattr(r, "evidence", {}) or {}
                        if isinstance(ev, dict):
                            for k in ("server", "powered_by", "technologies", "product"):
                                val = ev.get(k)
                                if isinstance(val, str) and val.strip():
                                    observed_banners.append(val.strip())
                                elif isinstance(val, list):
                                    observed_banners.extend(str(x) for x in val if x)
                        all_module_results.append(
                            {
                                "module": r.module_name,
                                "stage": stage.id,
                                "status": r.status,
                                "vulnerabilities": vulns,
                            }
                        )

                # Optional Blue Team Hardening stage enrichment
                if stage.run_hardening:
                    try:
                        from ..blueteam.hardening import HardeningAnalyzer

                        h_report = await HardeningAnalyzer(timeout=12).analyze(url)
                        state.hardening_score = h_report.score
                        state.hardening_grade = h_report.grade
                    except Exception as exc:
                        logger.warning("Playbook hardening step failed: %s", exc)

                # Optional CISA KEV 2026 passive tech match
                if stage.run_kev_match and observed_banners:
                    try:
                        from ..blueteam.kev_tracker import match_technologies_against_kev

                        kev_res = match_technologies_against_kev(observed_banners)
                        state.kev_matches = int(kev_res.get("match_count", 0))
                    except Exception as exc:
                        logger.warning("Playbook KEV match failed: %s", exc)

                state.stages[idx]["status"] = "completed"
                state.stages[idx]["findings_count"] = len(stage_findings)
                state.stages[idx]["duration_seconds"] = round(time.monotonic() - stage_t0, 2)
                state.total_vulnerabilities = len(all_findings)

                await self._emit(
                    event_callback,
                    {
                        "type": "playbook_stage_complete",
                        "run_id": rid,
                        "stage_index": idx,
                        "stage": state.stages[idx],
                        "total_vulnerabilities": state.total_vulnerabilities,
                    },
                )

            # Post-run Blue Team enrichment: Critic, Defensive Rules, Evidence Vault
            if playbook.auto_critic and all_findings:
                critic = evaluate_and_correlate_findings(all_findings)
                state.critic_summary = {
                    "unique_count": critic["unique_count"],
                    "duplicates_removed": critic["duplicates_removed"],
                    "confirmed_high_confidence": critic["confirmed_high_confidence"],
                    "needs_human_verification": critic["needs_human_verification"],
                    "likely_false_positive": critic["likely_false_positive"],
                }

            if playbook.auto_rules:
                from ..blueteam.detection_rules import generate_defensive_rules

                state.defensive_rules = generate_defensive_rules(all_findings, target=url)

            if playbook.auto_vault:
                import json

                from ..blueteam.evidence_vault import EvidenceVault

                vault_payload = json.dumps(
                    {
                        "run_id": rid,
                        "playbook": playbook.id,
                        "target": url,
                        "total_vulnerabilities": len(all_findings),
                        "findings": all_findings[:200],
                    },
                    indent=2,
                    default=str,
                )
                rec = EvidenceVault().store(
                    vault_payload, source=f"playbook:{playbook.id}", kind="playbook_report", scan_id=rid
                )
                state.evidence_id = rec.id

            state.status = "completed"
            state.completed_at = datetime.now(UTC).isoformat()
            state.duration_seconds = round(time.monotonic() - t0, 2)

            final_payload = {
                **state.to_dict(),
                "results": all_module_results,
            }
            await self._emit(event_callback, {"type": "playbook_complete", "run_id": rid, "report": final_payload})
            return final_payload

        except LicenseError:
            raise
        except Exception as exc:
            state.status = "failed"
            state.error = str(exc)
            state.completed_at = datetime.now(UTC).isoformat()
            state.duration_seconds = round(time.monotonic() - t0, 2)
            await self._emit(event_callback, {"type": "playbook_error", "run_id": rid, "error": str(exc)})
            raise
