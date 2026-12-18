"""Scanner engine. Modules load on first use, not at import."""

import asyncio
import importlib
import json
import logging
import pkgutil
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ..modules.base_scanner import BaseScanner
from ..reporting.templates import ReportTemplateManager
from .chain_analyzer import ChainAnalyzer
from .config import Config
from .exceptions import LicenseError, ScannerException
from .http_client import HTTPClient, detect_block_reason
from .login import FormLogin, perform_form_login
from .orchestration import extract_signals, plan_followups
from .security.licensing import (
    DEFENSIVE_MODULES,
    LicenseInfo,
    LicenseManager,
    get_license_manager,
    get_module_tier,
    is_offensive_module,
)

logger = logging.getLogger(__name__)


@dataclass
class ScanResult:
    """Consolidated scan result with rich metadata."""

    module_name: str
    status: str
    details: str
    vulnerabilities: list[dict[str, Any]] = field(default_factory=list)
    evidence: dict[str, Any] = field(default_factory=dict)
    timestamp: datetime = field(default_factory=lambda: datetime.now(UTC))
    duration: float = 0.0
    risk_level: str = "unknown"


# Modules that resolve and connect without the shared HTTP client (raw sockets,
# their own sessions or an external binary). Connection-time scope checks do not
# reach them.
OWN_CONNECTION_MODULES = frozenset(
    {
        "port_scanner",
        "protocol_scanner",
        "recursive_scanner",
        "nmap_scanner",
        "gobuster_scanner",
        "nikto_scanner",
        "nuclei_scanner",
        "ffuf_scanner",
    }
)

# Modules that test the one URL they are given and never read the injection
# surface. With crawling on they also run against a few URLs from the site map,
# picked for what each looks for; otherwise a crawl scan from the home page
# would never point them at an API route or a parameterised link.
PAGE_MODULE_TARGETS: dict[str, str] = {
    "open_redirect": "redirect",
    "exception_scanner": "query",
    "cors_scanner": "api",
    "csrf_scanner": "forms",
}


def _with_url(vuln: Any, url: str) -> Any:
    """The finding with ``url`` set when the module left it out."""
    if isinstance(vuln, dict) and not vuln.get("url"):
        return {**vuln, "url": url}
    return vuln


# ── Lazy Module Registry ──────────────────────────────────────────────
# Maps module_id -> (module_path, class_name) for deferred imports.
# Modules are only imported and instantiated when selected for a scan.
MODULE_REGISTRY: dict[str, tuple[str, str]] = {
    "recon_scanner": ("sentinel_dast.modules.recon_scanner", "ReconScanner"),
    "subdomain_scanner": ("sentinel_dast.modules.subdomain_scanner", "SubdomainScanner"),
    "xss_scanner": ("sentinel_dast.modules.xss_scanner", "XSSScanner"),
    "sqli_scanner": ("sentinel_dast.modules.sqli_scanner", "SQLIScanner"),
    "lfi_scanner": ("sentinel_dast.modules.lfi_rfi_scanner", "LfiRfiScanner"),
    "ssrf_scanner": ("sentinel_dast.modules.ssrf_scanner", "SSRFScanner"),
    "cmd_injection": ("sentinel_dast.modules.command_injection_scanner", "CommandInjectionScanner"),
    "misconfig": ("sentinel_dast.modules.security_misconfig_scanner", "SecurityMisconfigScanner"),
    "xxe_scanner": ("sentinel_dast.modules.xxe_scanner", "XXEScanner"),
    "ssti_scanner": ("sentinel_dast.modules.ssti_scanner", "SSTIScanner"),
    "deserialization": ("sentinel_dast.modules.deserialization_scanner", "DeserializationScanner"),
    "graphql_scanner": ("sentinel_dast.modules.graphql_scanner", "GraphQLScanner"),
    "jwt_scanner": ("sentinel_dast.modules.jwt_scanner", "JWTScanner"),
    "api_scanner": ("sentinel_dast.modules.api_scanner", "ApiScanner"),
    "auth_scanner": ("sentinel_dast.modules.auth_scanner", "AuthScanner"),
    "cors_scanner": ("sentinel_dast.modules.cors_scanner", "CORSScanner"),
    "csrf_scanner": ("sentinel_dast.modules.csrf_scanner", "CsrfScanner"),
    "open_redirect": ("sentinel_dast.modules.open_redirect_scanner", "OpenRedirectScanner"),
    "proto_pollution": ("sentinel_dast.modules.proto_pollution_scanner", "ProtoPollutionScanner"),
    "webshell_scanner": ("sentinel_dast.modules.webshell_scanner", "WebshellScanner"),
    "robots_scanner": ("sentinel_dast.modules.robots_txt_scanner", "RobotsTxtScanner"),
    "ssi_scanner": ("sentinel_dast.modules.ssi_scanner", "SSIScanner"),
    "js_secrets_scanner": ("sentinel_dast.modules.js_secrets_scanner", "JSSecretsScanner"),
    "port_scanner": ("sentinel_dast.modules.port_scanner", "PortScanner"),
    "broken_access_control": ("sentinel_dast.modules.broken_access_control_scanner", "BrokenAccessControlScanner"),
    "cloud_scanner": ("sentinel_dast.modules.cloud_scanner", "CloudScanner"),
    "directory_scanner": ("sentinel_dast.modules.directory_scanner", "DirectoryScanner"),
    "headers_scanner": ("sentinel_dast.modules.headers_scanner", "HeadersScanner"),
    "race_condition": ("sentinel_dast.modules.race_condition_scanner", "RaceConditionScanner"),
    "security_txt_scanner": ("sentinel_dast.modules.security_txt_scanner", "SecurityTxtScanner"),
    "dependency_scanner": ("sentinel_dast.modules.dependency_scanner", "DependencyScanner"),
    "waf_detector": ("sentinel_dast.modules.waf_detector", "WAFDetector"),
    "logging_scanner": ("sentinel_dast.modules.logging_scanner", "LoggingScanner"),
    "websocket_scanner": ("sentinel_dast.modules.websocket_scanner", "WebSocketScanner"),
    "rate_limit_scanner": ("sentinel_dast.modules.rate_limit_scanner", "RateLimitScanner"),
    "grpc_scanner": ("sentinel_dast.modules.grpc_scanner", "GRPCScanner"),
    "mobile_api_scanner": ("sentinel_dast.modules.mobile_api_scanner", "MobileAPIScanner"),
    "recursive_scanner": ("sentinel_dast.modules.recursive_scanner", "RecursiveScanner"),
    "exception_scanner": ("sentinel_dast.modules.exception_scanner", "ExceptionScanner"),
    "supply_chain_scanner": ("sentinel_dast.modules.supply_chain_scanner", "SupplyChainScanner"),
    "nmap_scanner": ("sentinel_dast.modules.nmap_scanner", "NmapScanner"),
    "gobuster_scanner": ("sentinel_dast.modules.gobuster_scanner", "GobusterScanner"),
    "nikto_scanner": ("sentinel_dast.modules.nikto_scanner", "NiktoScanner"),
    "wordlist_builder": ("sentinel_dast.modules.wordlist_builder", "WordlistBuilder"),
    "sse_scanner": ("sentinel_dast.modules.sse_scanner", "SSEScanner"),
    "protocol_scanner": ("sentinel_dast.modules.protocol_scanner", "ProtocolScanner"),
    "credential_scanner": ("sentinel_dast.modules.credential_scanner", "CredentialScanner"),
    "ldap_ad_scanner": ("sentinel_dast.modules.ldap_ad_scanner", "LDAPADScanner"),
    "nuclei_scanner": ("sentinel_dast.modules.nuclei_scanner", "NucleiScanner"),
    "ffuf_scanner": ("sentinel_dast.modules.ffuf_scanner", "FFufScanner"),
    "active_posture_scanner": ("sentinel_dast.modules.active_posture_scanner", "ActivePostureScanner"),
    "ai_surface_scanner": ("sentinel_dast.modules.ai_surface_scanner", "AISurfaceScanner"),
    # Attack-surface additions: each one fills a gap the other engines cannot.
    "nosqli_scanner": ("sentinel_dast.modules.nosqli_scanner", "NoSQLInjectionScanner"),
    "crlf_scanner": ("sentinel_dast.modules.crlf_scanner", "CRLFScanner"),
    "mass_assignment": ("sentinel_dast.modules.mass_assignment_scanner", "MassAssignmentScanner"),
    "request_smuggling": ("sentinel_dast.modules.request_smuggling_scanner", "RequestSmugglingScanner"),
    # Bug-bounty essentials.
    "subdomain_takeover": ("sentinel_dast.modules.subdomain_takeover_scanner", "SubdomainTakeoverScanner"),
    "idor_scanner": ("sentinel_dast.modules.idor_scanner", "IDORScanner"),
    "bola_scanner": ("sentinel_dast.modules.bola_scanner", "BOLAScanner"),
    "blind_xss": ("sentinel_dast.modules.blind_xss_scanner", "BlindXSSScanner"),
    "cache_poisoning": ("sentinel_dast.modules.cache_poisoning_scanner", "CachePoisoningScanner"),
    "oauth_scanner": ("sentinel_dast.modules.oauth_scanner", "OAuthScanner"),
    "email_security": ("sentinel_dast.modules.email_security_scanner", "EmailSecurityScanner"),
}


def _load_module_class(module_id: str) -> type[BaseScanner]:
    """
    Lazily import and return the scanner class for the given module ID.

    Raises:
        ScannerException: If the module cannot be loaded.
    """
    if module_id not in MODULE_REGISTRY:
        raise ScannerException(f"Unknown module: {module_id}")

    module_path, class_name = MODULE_REGISTRY[module_id]
    try:
        mod = importlib.import_module(module_path)
        cls = getattr(mod, class_name)
        return cls
    except (ImportError, AttributeError) as e:
        raise ScannerException(f"Failed to load module '{module_id}' from {module_path}: {e}") from e


class ScannerEngine:
    """
    High-performance security scanning orchestrator with lazy module loading.

    Modules are NOT imported at init time. Instead, they are loaded on-demand
    when selected for a scan, reducing startup time and memory usage.
    """

    def __init__(
        self,
        config: Config,
        enable_dynamic_discovery: bool = False,
        license_manager: LicenseManager | None = None,
        auth_headers: dict[str, str] | None = None,
        auth_cookies: dict[str, str] | None = None,
    ):
        self.config = config
        self.http_client = HTTPClient(config.network)
        # Authenticated engagements: every module's requests carry these.
        if auth_headers or auth_cookies:
            self.http_client.set_auth_headers(auth_headers, auth_cookies)
        self.license_manager = license_manager or get_license_manager()
        self.scope_domains: list[str] = []
        # Optional host predicate applied on top of scope_domains (bug bounty
        # program exclusions). Every request and redirect hop must pass it.
        self.scope_filter: Callable[[str], bool] | None = None
        # Predicate over resolved IP addresses (a program's excluded CIDR ranges),
        # enforced by the HTTP client's resolver when connections are made.
        self.address_filter: Callable[[str], bool] | None = None
        self.semaphore = asyncio.Semaphore(config.scanner.concurrent_requests)
        self.results: list[ScanResult] = []
        self.start_time: datetime | None = None
        self.end_time: datetime | None = None
        self.target_url: str | None = None
        self.template_manager = ReportTemplateManager()
        self.enable_dynamic_discovery = enable_dynamic_discovery
        # When True, surface discovery follows same-host links and form actions.
        self.crawl = False
        # Optional form login run before the preflight; its session cookies are
        # attached to every in-scope request. A failed login aborts the scan.
        self.form_login: FormLogin | None = None
        # Second account for two-role authorisation checks (bola_scanner): static
        # headers/cookies, a form login with the same login page, or both.
        self.alt_auth_headers: dict[str, str] = {}
        self.alt_auth_cookies: dict[str, str] = {}
        self.alt_login: FormLogin | None = None
        self._alt_client: HTTPClient | None = None
        # OpenAPI / Swagger, HAR or Burp XML files whose requests seed the surface.
        self.import_files: list[str] = []

        # Lazy module cache: modules are instantiated on first use
        self._module_cache: dict[str, BaseScanner] = {}

        # Optionally discover additional modules dynamically
        if self.enable_dynamic_discovery:
            self._discover_modules()

        logger.info(f"Scanner engine initialized with {len(MODULE_REGISTRY)} registered modules (lazy loading)")

    @property
    def modules(self) -> dict[str, BaseScanner]:
        """
        Property that returns all instantiated modules.
        For backward compatibility with code that iterates over engine.modules.
        Note: This eagerly instantiates ALL modules. Prefer get_module() for lazy access.
        """
        for module_id in MODULE_REGISTRY:
            if module_id not in self._module_cache:
                try:
                    self._module_cache[module_id] = self._instantiate_module(module_id)
                except Exception as e:
                    logger.warning(f"Could not instantiate module {module_id}: {e}")
        return self._module_cache

    def _instantiate_module(self, module_id: str) -> BaseScanner:
        """Instantiate a single module by ID."""
        cls = _load_module_class(module_id)
        return cls(self.config, self.http_client)

    def get_module(self, module_id: str) -> BaseScanner:
        """
        Get a module instance by ID, instantiating it lazily if needed.

        Args:
            module_id: The module identifier.

        Returns:
            BaseScanner: The scanner module instance.

        Raises:
            ScannerException: If the module ID is unknown.
        """
        if module_id not in self._module_cache:
            self._module_cache[module_id] = self._instantiate_module(module_id)
        return self._module_cache[module_id]

    def get_available_module_ids(self) -> list[str]:
        """Get list of all registered module IDs without instantiating them."""
        return list(MODULE_REGISTRY.keys())

    def _discover_modules(self) -> None:
        """Dynamically discover and register scanning modules from the modules package."""
        modules_path = Path(__file__).parent.parent / "modules"
        discovered_count = 0

        for _, name, is_pkg in pkgutil.iter_modules([str(modules_path)]):
            if is_pkg or name == "base_scanner" or name.startswith("__"):
                continue

            # Check if already in registry
            module_id = name.replace("_scanner", "").replace("_module", "")
            if module_id in MODULE_REGISTRY:
                continue

            try:
                module = importlib.import_module(f"sentinel_dast.modules.{name}")
                for attr_name in dir(module):
                    attr = getattr(module, attr_name)
                    if isinstance(attr, type) and issubclass(attr, BaseScanner) and attr is not BaseScanner:
                        MODULE_REGISTRY[module_id] = (f"sentinel_dast.modules.{name}", attr_name)
                        discovered_count += 1
                        logger.debug(f"Dynamically registered module: {module_id} ({attr_name})")
                        break

            except Exception as e:
                logger.error(f"Failed to load module {name}: {e}")

        if discovered_count > 0:
            logger.info(f"Dynamically discovered {discovered_count} additional modules")

    def get_module_list(self) -> list[dict[str, str]]:
        """Get list of all available modules with their info."""
        module_list = []
        for module_id in MODULE_REGISTRY:
            try:
                scanner = self.get_module(module_id)
                module_list.append(
                    {
                        "id": module_id,
                        "name": scanner.name,
                        "description": getattr(scanner, "description", "Security scanner module"),
                        "version": getattr(scanner, "version", "1.0.0"),
                        "capabilities": getattr(scanner, "capabilities", []),
                        "tier": get_module_tier(module_id),
                        "requires_license": is_offensive_module(module_id),
                    }
                )
            except Exception as e:
                module_list.append(
                    {
                        "id": module_id,
                        "name": module_id,
                        "description": f"Module load error: {e}",
                        "version": "unknown",
                        "capabilities": [],
                        "tier": get_module_tier(module_id),
                        "requires_license": is_offensive_module(module_id),
                    }
                )
        return sorted(module_list, key=lambda x: x["name"])

    def get_module_count(self) -> int:
        """Get total number of registered modules."""
        return len(MODULE_REGISTRY)

    def _require_license(self, module_ids: list[str], url: str) -> None:
        """License check for ``module_ids`` against the target and every extra scope domain.

        A domain-restricted license covers specific hosts. ``--scope`` widens
        where requests may go, so each extra domain must be covered as well,
        including its subdomains, which scope_domains always admits.
        """
        info = self.license_manager.require_offensive_license(module_ids, target_url=url)
        if not isinstance(info, LicenseInfo) or not info.allowed_domains:
            return
        uncovered = [d for d in self.scope_domains if not info.covers_domain_tree(d)]
        if uncovered:
            raise LicenseError(
                f"License '{info.license_id}' does not cover scope domain(s) {', '.join(uncovered)} "
                f"(allowed: {', '.join(info.allowed_domains)}).",
                context={"uncovered_scope": uncovered},
            )

    async def scan_target(
        self,
        url: str,
        module_names: list[str] | None = None,
        progress_callback: Callable | None = None,
        result_callback: Callable | None = None,
        auto: bool = False,
        max_rounds: int = 3,
        crawl: bool = False,
    ) -> list[ScanResult]:
        """
        Execute a full security assessment on the target URL.

        Only the selected modules are loaded and instantiated. When ``auto`` is
        set, follow-on modules are chained in from what the scan discovers
        (signals -> triggers) for up to ``max_rounds`` rounds.
        """
        self.target_url = url
        if not self.config.validate_target(url):
            raise ScannerException(f"Permission denied: Target '{url}' is blacklisted or not in whitelist.")

        self.http_client.bind_scope(url, self.scope_domains)
        if self.import_files:
            from .imports import load_seed_file

            seed_points: list[Any] = []
            seed_routes: list[str] = []
            for path in self.import_files:
                points, routes = load_seed_file(path, url)
                seed_points.extend(points)
                seed_routes.extend(routes)
            self.http_client.seed_points = seed_points
            self.http_client.seed_routes = seed_routes
            logger.info(
                "Imported %d input(s) and %d route(s) from %d file(s)",
                len(seed_points),
                len(seed_routes),
                len(self.import_files),
            )
        if self.scope_filter is not None:
            self.http_client.restrict_scope(self.scope_filter)
        if self.address_filter is not None:
            self.http_client.restrict_addresses(self.address_filter)
        # Modules read this flag when they map the injection surface.
        self.crawl = crawl
        self.http_client._crawl = getattr(self.http_client, "_crawl", False) or crawl
        # One site map per scan: never reuse a crawl (or its task) from an earlier run.
        self.http_client._site_maps = {}

        if module_names:
            active_module_ids = module_names
        else:
            # Default to all modules when licensed, or defensive-only modules when unlicensed.
            if self.license_manager.get_status().get("licensed"):
                active_module_ids = list(MODULE_REGISTRY.keys())
            else:
                active_module_ids = [mid for mid in MODULE_REGISTRY if mid in DEFENSIVE_MODULES]

        # Verify selected modules exist in registry
        for mid in active_module_ids:
            if mid not in MODULE_REGISTRY:
                raise ScannerException(f"Unknown module requested: {mid}")

        # Enforce offensive licensing before loading or executing any active attack module.
        self._require_license(active_module_ids, url)

        # Lazy-load only the selected modules
        load_start = time.monotonic()
        for mid in active_module_ids:
            if mid not in self._module_cache:
                try:
                    self._module_cache[mid] = self._instantiate_module(mid)
                except Exception as e:
                    logger.error(f"Failed to load module {mid}: {e}")
        load_time = time.monotonic() - load_start
        logger.info(f"Loaded {len(active_module_ids)} modules in {load_time:.3f}s for scan on {url}")

        self.start_time = datetime.now(UTC)
        self.results = []

        # Adaptive semaphore: use configured concurrency or default to 5
        concurrency = getattr(self.config.scanner, "concurrent_requests", 5)
        semaphore = asyncio.Semaphore(min(concurrency, len(active_module_ids)))

        async def sem_run(mid: str) -> ScanResult:
            async with semaphore:
                return await self._run_module(mid, url, progress_callback)

        try:
            await self.http_client.start()

            if self.form_login is not None:
                await perform_form_login(self.http_client, self.form_login)
            if self.alt_login is not None or self.alt_auth_headers or self.alt_auth_cookies:
                self._alt_client = self.http_client.with_identity(self.alt_auth_headers, self.alt_auth_cookies)
                await self._alt_client.start()
                if self.alt_login is not None:
                    await perform_form_login(self._alt_client, self.alt_login)
                self.http_client.alt_identity = self._alt_client

            # Preflight: if the target serves a WAF/bot-challenge or hard block,
            # every module would just analyze that protection page and report its
            # missing headers / absent content as "findings". Detect it once and
            # abort with a clear status instead of emitting unreliable results.
            preflight = await self.http_client.get(url)
            if preflight is not None:
                block_reason = detect_block_reason(preflight.status, preflight.headers)
                if block_reason:
                    final_url = str(getattr(preflight, "url", "") or url)
                    logger.warning("Target behind protection (%s); aborting to avoid unreliable findings", block_reason)
                    blocked = ScanResult(
                        module_name="Preflight",
                        status="Blocked",
                        details=(
                            f"Target returned HTTP {preflight.status} with signals of {block_reason}. "
                            "The scanner was served a protection/challenge page, not the real application, "
                            "so module findings are suppressed as unreliable. Allowlist the scanner source "
                            "or disable the challenge to scan this target."
                        ),
                        vulnerabilities=[],
                        evidence={"final_url": final_url, "status": preflight.status, "reason": block_reason},
                        risk_level="info",
                        duration=0.0,
                    )
                    self.results = [blocked]
                    if result_callback:
                        if asyncio.iscoroutinefunction(result_callback):
                            await result_callback(blocked)
                        else:
                            result_callback(blocked)
                    return self.results

            async def run_round(mids: list[str]) -> None:
                round_tasks = [asyncio.create_task(sem_run(mid), name=mid) for mid in mids]
                for coro in asyncio.as_completed(round_tasks):
                    try:
                        result = await coro
                        self.results.append(result)

                        if progress_callback:
                            progress_callback(result.module_name, "completed", 100)

                        if result_callback:
                            if asyncio.iscoroutinefunction(result_callback):
                                await result_callback(result)
                            else:
                                result_callback(result)

                    except Exception as e:
                        logger.error(f"Module task failed: {e}")

            await run_round(active_module_ids)

            # --- AUTO ORCHESTRATION: chain follow-on scans from what was found ---
            if auto:
                ran: set[str] = set(active_module_ids)
                for round_no in range(max_rounds):
                    signals = extract_signals(self.results)
                    followups = plan_followups(signals, ran, MODULE_REGISTRY)
                    if not followups:
                        break
                    # Filter out offensive follow-ups when no valid offensive license is active.
                    allowed_followups: list[str] = []
                    for mid in followups:
                        if is_offensive_module(mid):
                            try:
                                self._require_license([mid], url)
                                allowed_followups.append(mid)
                            except LicenseError:
                                logger.info("Skipping offensive auto-followup '%s' (no valid offensive license)", mid)
                        else:
                            allowed_followups.append(mid)
                    ran.update(followups)
                    if not allowed_followups:
                        continue
                    logger.info("Auto round %d: signals=%s -> %s", round_no + 1, sorted(signals), allowed_followups)
                    for mid in allowed_followups:
                        if mid not in self._module_cache:
                            try:
                                self._module_cache[mid] = self._instantiate_module(mid)
                            except Exception as e:
                                logger.error("Failed to load triggered module %s: %s", mid, e)
                    loadable = [m for m in allowed_followups if m in self._module_cache]
                    await run_round(loadable)

            # --- POST-SCAN ANALYSIS: CHAINING ---
            if self.results:
                logger.info("Running post-scan Chain Analysis...")
                analyzer = ChainAnalyzer()
                chains = analyzer.analyze(self.results)

                if chains:
                    chain_vulnerabilities = [analyzer._format_chain_as_vulnerability(c) for c in chains]
                    chain_result = ScanResult(
                        module_name="ChainAnalyzer",
                        status="Completed",
                        details=f"Identified {len(chains)} attack chains.",
                        vulnerabilities=chain_vulnerabilities,
                        evidence={"chains": [c.__dict__ for c in chains]},
                        risk_level="critical" if any(c.risk_level == "critical" for c in chains) else "high",
                        duration=0.0,
                    )
                    self.results.append(chain_result)
                    logger.info(f"Chain Analysis added {len(chains)} complex findings.")

        finally:
            if self._alt_client is not None:
                await self._alt_client.close()
                self._alt_client = None
            await self.http_client.close()
            # The client may have been replaced with a stub (tests, plugins); close it too.
            closer = getattr(self.http_client, "close", None)
            if closer is not None:
                try:
                    result = closer()
                    if asyncio.iscoroutine(result):
                        await result
                except Exception:  # noqa: BLE001 - cleanup must not mask the scan result
                    pass
            self.end_time = datetime.now(UTC)

        return self.results

    async def _run_module(self, module_id: str, url: str, progress_callback: Callable | None) -> ScanResult:
        """Run an individual module with timing and error isolation."""
        if (self.scope_filter is not None or self.address_filter is not None) and module_id in OWN_CONNECTION_MODULES:
            # These modules resolve and connect on their own (raw sockets or an
            # external tool): the program's host exclusions, excluded ranges,
            # redirect checks and rate ceiling all live in the shared HTTP
            # client and never see their traffic. A program-bound scan skips them.
            return ScanResult(
                module_name=module_id,
                status="Skipped",
                details=(
                    "Skipped in a program scan: this module opens its own connections, so the program's "
                    "exclusions, redirect checks and rate limit cannot be applied to it."
                ),
                risk_level="info",
            )
        module = self.get_module(module_id)
        start = datetime.now(UTC)

        try:
            if progress_callback:
                progress_callback(module_id, "starting", 0)

            raw_result = await module.scan(url, progress_callback)
            if self.crawl and module_id in PAGE_MODULE_TARGETS:
                raw_result = await self._scan_crawled(module, module_id, url, raw_result)
            duration = (datetime.now(UTC) - start).total_seconds()

            return ScanResult(
                module_name=module_id,
                status=raw_result.get("status", "Completed"),
                details=raw_result.get("details", ""),
                vulnerabilities=raw_result.get("vulnerabilities", []),
                evidence=raw_result.get("evidence", {}),
                duration=duration,
                risk_level=raw_result.get("risk_level", "info"),
            )

        except Exception as e:
            logger.exception(f"Module '{module_id}' crashed: {e}")
            return ScanResult(
                module_name=module_id,
                status="Error",
                details=str(e),
                duration=(datetime.now(UTC) - start).total_seconds(),
                risk_level="unknown",
            )

    async def _scan_crawled(
        self, module: BaseScanner, module_id: str, url: str, first: dict[str, Any]
    ) -> dict[str, Any]:
        """Run a page-level module on the site-map URLs it is suited to and merge the findings."""
        from .injection import crawl_targets

        merged = dict(first)
        # Several URLs now feed one result: each finding says which one it is about,
        # and the same finding on two URLs stays two findings.
        vulnerabilities = [_with_url(v, url) for v in first.get("vulnerabilities") or []]
        seen = {json.dumps(v, sort_keys=True, default=str) for v in vulnerabilities}
        extra = await crawl_targets(self.http_client, url, PAGE_MODULE_TARGETS[module_id])
        for target in extra:
            try:
                result = await module.scan(target, None)
            except Exception as exc:  # noqa: BLE001 - one crawled URL must not sink the module
                logger.debug("Module %s failed on crawled URL %s: %s", module_id, target, exc)
                continue
            for vuln in result.get("vulnerabilities") or []:
                vuln = _with_url(vuln, target)
                key = json.dumps(vuln, sort_keys=True, default=str)
                if key not in seen:
                    seen.add(key)
                    vulnerabilities.append(vuln)
        merged["vulnerabilities"] = vulnerabilities
        if extra:
            evidence = dict(merged.get("evidence") or {})
            evidence["crawled_targets"] = extra
            merged["evidence"] = evidence
        added = len(vulnerabilities) - len(first.get("vulnerabilities") or [])
        if added:
            merged["details"] = (
                f"{merged.get('details') or ''} Crawled URLs: {added} more finding(s) across {len(extra)} URL(s)."
            ).strip()
        if vulnerabilities and not first.get("vulnerabilities"):
            merged["status"] = "Vulnerable"
            merged["risk_level"] = max(
                (str(v.get("severity") or "info").lower() for v in vulnerabilities),
                key=lambda level: (
                    ["info", "low", "medium", "high", "critical"].index(level)
                    if level in ("info", "low", "medium", "high", "critical")
                    else 0
                ),
            )
        return merged

    async def get_scan_summary_async(self) -> dict[str, Any]:
        """Generate high-level statistics with async capability for HTTP stats."""
        if not self.results:
            return {"error": "No results available"}

        vuln_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        total_vulns = 0

        for res in self.results:
            for v in res.vulnerabilities:
                sev = v.get("severity", "info").lower()
                if sev in vuln_counts:
                    vuln_counts[sev] += 1
                    total_vulns += 1

        duration = (self.end_time - self.start_time).total_seconds() if self.end_time else 0
        http_stats = await self.http_client.get_stats() if self.http_client else {}

        return {
            "target": self.target_url,
            "scan_duration": round(duration, 2),
            "total_modules": len(self.results),
            "vulnerability_counts": vuln_counts,
            "total_vulnerabilities": total_vulns,
            "http_stats": http_stats,
            "timestamp": self.start_time.isoformat() if self.start_time else None,
        }

    def get_scan_summary(self) -> dict[str, Any]:
        """Synchronous version for internal metrics."""
        vuln_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        total_vulns = 0
        for res in self.results:
            for v in res.vulnerabilities:
                sev = v.get("severity", "info").lower()
                if sev in vuln_counts:
                    vuln_counts[sev] += 1
                    total_vulns += 1

        duration = (self.end_time - self.start_time).total_seconds() if self.end_time and self.start_time else 0
        return {
            "target": self.target_url,
            "scan_duration": round(duration, 2),
            "total_modules": len(self.results),
            "vulnerability_counts": vuln_counts,
            "total_vulnerabilities": total_vulns,
            "status": "completed" if self.end_time else "running",
            "start_time": self.start_time.isoformat() if self.start_time else None,
        }

    def export_results(self, format_type: str = "json") -> str:
        """Export results in a specific format for CLI output or redirection."""
        from ..reporting.formatters import HTMLFormatter, JSONFormatter, MarkdownFormatter, TXTFormatter

        scan_data = {"summary": self.get_scan_summary(), "results": [r.__dict__ for r in self.results]}

        if format_type.lower() == "json":
            return JSONFormatter().format_report(scan_data)
        elif format_type.lower() == "txt":
            return TXTFormatter().format_report(scan_data)
        elif format_type.lower() == "html":
            return HTMLFormatter().format_report(scan_data)
        elif format_type.lower() == "md":
            return MarkdownFormatter().format_report(scan_data)
        elif format_type.lower() == "sarif":
            from ..reporting.sarif_formatter import SARIFFormatter

            return SARIFFormatter().format_report(scan_data)
        else:
            raise ScannerException(f"Unsupported export format: {format_type}")

    def generate_comprehensive_report(self, output_dir: str = "output/reports") -> dict[str, str]:
        """Orchestrate report generation across all supported formats and templates."""
        from ..reporting.formatters import HTMLFormatter, JSONFormatter, MarkdownFormatter, TXTFormatter

        output_path = Path(output_dir)
        output_path.mkdir(parents=True, exist_ok=True)
        timestamp = datetime.now(UTC).strftime("%Y%m%d_%H%M%S")

        scan_data = {
            "url": self.target_url,
            "timestamp": (
                self.start_time.strftime("%Y-%m-%d %H:%M:%S")
                if self.start_time
                else datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S")
            ),
            "scan_type": "Comprehensive Security Assessment",
            "summary": self.get_scan_summary(),
            "results": [r.__dict__ for r in self.results],
            "modules": list(MODULE_REGISTRY.keys()),
        }

        generated_files = {}

        report_map = {
            "json": (JSONFormatter(), f"report_{timestamp}.json"),
            "txt": (TXTFormatter(), f"report_{timestamp}.txt"),
            "html": (HTMLFormatter(), f"report_{timestamp}.html"),
            "md": (MarkdownFormatter(), f"report_{timestamp}.md"),
        }

        for fmt, (formatter, filename) in report_map.items():
            try:
                content = formatter.format_report(scan_data)
                path = output_path / filename
                path.write_text(content, encoding="utf-8")
                generated_files[fmt] = str(path)
            except Exception as e:
                logger.error(f"Failed to generate {fmt} report: {e}")

        for t_type in self.template_manager.list_templates():
            try:
                content = self.template_manager.generate_report(t_type, scan_data)
                filename = f"{t_type}_{timestamp}.md"
                path = output_path / filename
                path.write_text(content, encoding="utf-8")
                generated_files[t_type] = str(path)
            except Exception as e:
                logger.error(f"Failed to generate {t_type} template: {e}")

        return generated_files

    async def diagnostic_check(self) -> dict[str, Any]:
        """Perform system health and readiness diagnostics."""
        health = {
            "status": "healthy",
            "issues": [],
            "stats": {
                "modules_registered": len(MODULE_REGISTRY),
                "modules_loaded": len(self._module_cache),
                "http_client": "active" if self.http_client else "inactive",
                "config_loaded": True,
            },
        }

        wordlists_dir = Path("wordlists")
        if not wordlists_dir.exists():
            health["issues"].append("Wordlists directory missing")
            health["status"] = "degraded"

        for d in ["output/reports", "output/logs", "output/temp"]:
            Path(d).mkdir(parents=True, exist_ok=True)

        return health
