"""
Advanced HTTPClient with connection pooling, rate limiting, and robust retry mechanisms.
"""

import asyncio
import logging
import socket
import time
from collections.abc import Callable
from typing import Any
from urllib.parse import urljoin, urlparse

import aiohttp
from aiohttp.abc import AbstractResolver
from aiohttp.resolver import DefaultResolver

from .config import NetworkConfig

logger = logging.getLogger(__name__)

REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})


def host_in_scope(url: str, target_host: str, extra_domains: list[str] | None = None) -> bool:
    """True when url's host is the scan target, or a host under an explicit scope domain."""
    host = urlparse(url).hostname
    if not host or not target_host:
        return False
    host = host.lower().rstrip(".")
    target_host = target_host.lower().rstrip(".")
    if host == target_host:
        return True
    for domain in extra_domains or []:
        domain = domain.lower().strip().lstrip("*").lstrip(".")
        if domain and (host == domain or host.endswith("." + domain)):
            return True
    return False


def detect_block_reason(status: int, headers: Any) -> str | None:
    """Return a human reason when a response is a WAF/bot challenge or hard block.

    Such a response is the protection layer's page, not the real application, so
    analyzing its body or headers yields misleading findings (e.g. "missing HSTS"
    on a challenge page). Callers use this to skip or flag unreliable results.
    """
    h = {str(k).lower(): str(v).lower() for k, v in dict(headers).items()}
    if "x-vercel-mitigated" in h or "x-vercel-challenge-token" in h:
        return "Vercel bot/attack challenge"
    if "cf-mitigated" in h or "x-cf-challenge" in h:
        return "Cloudflare challenge"
    if "x-datadome" in h or "x-datadome-cid" in h:
        return "DataDome challenge"
    if status == 429:
        return "rate limited (HTTP 429)"
    if status == 503 and ("cf-ray" in h or "cloudflare" in h.get("server", "")):
        return "Cloudflare challenge (HTTP 503)"
    return None


def response_reliability(response: Any) -> tuple[bool, str | None]:
    """Return (analyzable, reason) for a response.

    analyzable is False when the response is a WAF/bot challenge, an HTTP error
    status (>= 400), or missing. Content modules use this so they do not emit
    "missing header" / "absent content" findings about an error or challenge page
    that is not the real application.
    """
    if response is None:
        return False, "no response"
    status = getattr(response, "status", 0) or 0
    block = detect_block_reason(status, getattr(response, "headers", {}) or {})
    if block:
        return False, block
    if status >= 400:
        return False, f"HTTP {status}"
    return True, None


def _retry_after(headers: Any) -> float | None:
    """Seconds from a Retry-After header, capped so one hostile value cannot stall a scan."""
    raw = {str(k).lower(): str(v) for k, v in dict(headers or {}).items()}.get("retry-after")
    if not raw:
        return None
    try:
        return min(float(raw.strip()), 30.0)
    except ValueError:
        return None  # HTTP-date form: fall back to the progressive delay


def _effective_port(parsed: Any) -> int | None:
    """Port of a parsed URL, defaulting to 80/443 by scheme."""
    try:
        return parsed.port or {"http": 80, "https": 443}.get(parsed.scheme)
    except ValueError:
        return None


def _without_headers(headers: Any, names: set[str]) -> dict[str, Any]:
    """Copy of ``headers`` without the given (lowercase) header names."""
    return {str(k): v for k, v in dict(headers or {}).items() if str(k).lower() not in names}


def throttled_reason(response: Any) -> str | None:
    """Why this response exists if it is a throttle rather than an answer."""
    status = getattr(response, "status", 0)
    headers = {str(k).lower(): str(v).lower() for k, v in dict(getattr(response, "headers", {}) or {}).items()}
    if status == 429:
        return "rate limited (HTTP 429)"
    if status == 503 and "retry-after" in headers:
        return "throttled (HTTP 503 with Retry-After)"
    return None


class _AddressFilteringResolver(AbstractResolver):
    """DNS resolver that drops addresses the scope excludes, at connection time.

    A host check before the request is not enough against DNS rebinding: the
    name can resolve differently when the connection is made. Filtering what
    the connector actually connects to closes that gap. With no filter set it
    passes results through. Not consulted for IP literals (checked by scope)
    or when an upstream proxy resolves the target.
    """

    def __init__(self, owner: "HTTPClient") -> None:
        self._owner = owner
        self._inner: AbstractResolver | None = None

    async def resolve(self, host: str, port: int = 0, family: int = socket.AF_INET) -> list[dict[str, Any]]:
        if self._inner is None:
            self._inner = DefaultResolver()
        results = await self._inner.resolve(host, port, family)
        check = self._owner._address_filter
        if check is None:
            return list(results)
        allowed = []
        for result in results:
            try:
                if check(str(result["host"])):
                    allowed.append(result)
            except Exception:  # noqa: BLE001 - a broken filter fails closed
                continue
        if not allowed:
            raise OSError(f"every address of {host} is outside the allowed ranges")
        return allowed

    async def close(self) -> None:
        if self._inner is not None:
            await self._inner.close()


class RateLimiter:
    """Rate limiter for HTTP requests using a leaky bucket approach."""

    def __init__(self, requests_per_second: float):
        self.rate = requests_per_second
        self.interval = 1.0 / requests_per_second if requests_per_second > 0 else 0
        self.last_check = time.monotonic()
        self.lock = asyncio.Lock()

    async def wait(self):
        if self.interval <= 0:
            return

        async with self.lock:
            current = time.monotonic()
            elapsed = current - self.last_check
            if elapsed < self.interval:
                await asyncio.sleep(self.interval - elapsed)
            self.last_check = time.monotonic()


class HTTPClient:
    """HTTP client for asynchronous scanning. One session, one rate limit, one scope."""

    def __init__(self, config: NetworkConfig):
        self.config = config
        self.session: aiohttp.ClientSession | None = None
        self.rate_limiter = RateLimiter(config.rate_limit)
        self.request_count = 0
        self.error_count = 0
        self.retry_count = 0
        self.stealth_mode = False
        self._scope_host: str | None = None
        self._scope_domains: list[str] = []
        # Optional extra gate on top of host/domain scope, e.g. a bug bounty
        # program's exclusions. Receives a lowercase hostname.
        self._scope_filter: Callable[[str], bool] | None = None
        # Predicate over resolved IP addresses, applied by the connector's resolver.
        self._address_filter: Callable[[str], bool] | None = None
        self._blocked_hosts: set[str] = set()
        # The www/apex twin of the target, admitted once the target redirects to it.
        self._alias_hosts: set[str] = set()
        # Extra headers on every request, e.g. an Authorization bearer for an
        # authenticated engagement. Set by ``set_auth_headers``.
        self._auth_headers: dict[str, str] = {}
        self._auth_cookies: dict[str, str] = {}
        # Surface discovery follows same-host links when the engine enables this.
        self._crawl: bool = False
        # Site maps of the current scan, keyed by start URL (injection.crawl_site).
        self._site_maps: dict[str, Any] = {}
        # Client signed in as a second account, set by the engine for two-role
        # authorisation checks (bola_scanner). None when no second identity is given.
        self.alt_identity: HTTPClient | None = None
        # Injection points and routes imported from API descriptions or recorded
        # traffic; surface discovery adds the in-scope ones.
        self.seed_points: list[Any] = []
        self.seed_routes: list[str] = []

        # Enhanced connection pooling with optimizations
        self.connector_settings = {
            "limit": 100,  # Increased total connection pool size
            "limit_per_host": 30,  # Increased per-host connections
            "ttl_dns_cache": 600,  # Longer DNS cache (10 minutes)
            "use_dns_cache": True,
            "enable_cleanup_closed": True,
            "force_close": False,  # Keep connections alive
            "keepalive_timeout": 30,  # Keep connections alive for 30s
            "ssl": self.config.verify_ssl,
        }

    async def __aenter__(self):
        await self.start()
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        await self.close()

    def bind_scope(self, target_url: str, extra_domains: list[str] | None = None) -> None:
        """Lock later requests to the target host, plus any extra domains the operator named."""
        host = urlparse(target_url).hostname
        if not host:
            raise ValueError(f"Target URL has no host: {target_url}")
        self._scope_host = host.lower().rstrip(".")
        self._scope_domains = list(extra_domains or [])
        self._scope_filter = None
        self._blocked_hosts.clear()
        self._alias_hosts = set()

    def restrict_scope(self, host_filter: Callable[[str], bool] | None) -> None:
        """Add a host predicate every request (and every redirect hop) must also pass.

        Used for bug bounty programs: a wildcard may cover a host the program
        excludes, and the exclusion has to stop traffic, not just findings.
        """
        self._scope_filter = host_filter

    def restrict_addresses(self, address_filter: Callable[[str], bool] | None) -> None:
        """Refuse connections to resolved addresses the predicate rejects (excluded CIDR ranges)."""
        self._address_filter = address_filter

    def is_in_scope(self, url: str) -> bool:
        """True when a request to ``url`` is allowed by the bound scope."""
        if not self._scope_host:
            return True
        host = (urlparse(url).hostname or "").lower().rstrip(".")
        if host not in self._alias_hosts and not host_in_scope(url, self._scope_host, self._scope_domains):
            return False
        if self._scope_filter is not None:
            try:
                return bool(self._scope_filter(host))
            except Exception:  # noqa: BLE001 - a broken filter fails closed
                return False
        return True

    def _is_www_twin(self, host: str) -> bool:
        """True when ``host`` is the target with ``www.`` added or removed."""
        target = self._scope_host or ""
        return bool(target) and host != target and (host == "www." + target or target == "www." + host)

    def _admit_redirect_alias(self, url: str) -> bool:
        """Admit the target's www/apex twin when the target itself redirects there.

        ``example.com`` -> ``www.example.com`` is the same site behind a canonical
        redirect; refusing it would leave every module looking at a 301. Any other
        host still needs ``--scope``. A program filter, if installed, still decides.
        """
        host = (urlparse(url).hostname or "").lower().rstrip(".")
        if not self._is_www_twin(host):
            return False
        self._alias_hosts.add(host)
        if self.is_in_scope(url):
            logger.info("Target redirects to %s; treating it as the same site.", host)
            return True
        self._alias_hosts.discard(host)
        return False

    def _note_blocked(self, url: str) -> None:
        blocked = urlparse(url).hostname or url
        if blocked not in self._blocked_hosts:
            logger.warning("Refusing off-scope request to %s", blocked)
            self._blocked_hosts.add(blocked)

    def set_auth_headers(self, headers: dict[str, str] | None, cookies: dict[str, str] | None = None) -> None:
        """Send these headers/cookies with every request (authenticated scanning)."""
        self._auth_headers = {str(k): str(v) for k, v in (headers or {}).items() if k and v}
        self._auth_cookies = {str(k): str(v) for k, v in (cookies or {}).items() if k}

    def get_auth_headers(self) -> dict[str, str]:
        return dict(self._auth_headers)

    def get_auth_cookies(self) -> dict[str, str]:
        return dict(self._auth_cookies)

    def with_identity(
        self, headers: dict[str, str] | None = None, cookies: dict[str, str] | None = None
    ) -> "HTTPClient":
        """A client for another account (or none): same config, scope and rate limit, its own session.

        Used to replay a request as a second user or anonymously. The rate
        limiter is shared so the extra identity does not raise the request rate.
        """
        twin = HTTPClient(self.config)
        twin.rate_limiter = self.rate_limiter
        twin._scope_host = self._scope_host
        twin._scope_domains = list(self._scope_domains)
        twin._scope_filter = self._scope_filter
        twin._address_filter = self._address_filter
        twin._alias_hosts = set(self._alias_hosts)
        twin.set_auth_headers(headers, cookies)
        return twin

    def enable_stealth(self):
        """Compatibility flag. Requests are not rewritten."""
        self.stealth_mode = True

    async def start(self):
        """Initialize the async session with optimized settings."""
        if self.session is None:
            connector = aiohttp.TCPConnector(resolver=_AddressFilteringResolver(self), **self.connector_settings)
            timeout = aiohttp.ClientTimeout(total=self.config.timeout)

            # Base headers - will be overridden per request in stealth mode
            headers = {
                "User-Agent": self.config.user_agent,
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "Accept-Language": "en-US,en;q=0.5",
                "Accept-Encoding": "gzip, deflate",
                "Cache-Control": "no-cache",
                "DNT": "1",
            }

            self.session = aiohttp.ClientSession(
                connector=connector, timeout=timeout, headers=headers, raise_for_status=False
            )

    async def close(self) -> None:
        """Deep cleanup of connections."""
        if self.session:
            await self.session.close()
            # Grace period for underlying transport cleanup
            await asyncio.sleep(0.2)
            self.session = None

    async def request(self, method: str, url: str, **kwargs) -> aiohttp.ClientResponse | None:
        """
        Make a robust HTTP request with automatic retries, adaptive rate limiting, and evasion.
        """
        if not self.is_in_scope(url):
            self._note_blocked(url)
            return None

        if self.session is None:
            await self.start()

        kwargs.setdefault("allow_redirects", True)
        kwargs.setdefault("max_redirects", self.config.max_redirects)

        if self._auth_headers:
            merged = {**self._auth_headers, **{str(k): v for k, v in dict(kwargs.get("headers") or {}).items()}}
            kwargs["headers"] = merged
        if self._auth_cookies:
            cookie_header = "; ".join(f"{k}={v}" for k, v in self._auth_cookies.items())
            merged = {**{str(k): v for k, v in dict(kwargs.get("headers") or {}).items()}, "Cookie": cookie_header}
            kwargs["headers"] = merged

        for attempt in range(self.config.max_retries + 1):
            try:
                self.request_count += 1
                response = await self._send(method, url, kwargs)

                # [ADAPTIVE THROTTLING] Check for WAF blocks or Rate Limits.
                # _send has already read the body, so the connection is back in
                # the pool before we sleep and retry.
                if response.status in (429, 503):
                    if attempt >= self.config.max_retries:
                        self.retry_count += 1
                        return response  # hand the throttled response back, do not lose it
                    delay = _retry_after(response.headers) or float(5 * (attempt + 1))
                    logger.warning(
                        "Target is throttling (%s). Cool-down %.1fs (attempt %d/%d).",
                        response.status,
                        delay,
                        attempt + 1,
                        self.config.max_retries + 1,
                    )
                    await asyncio.sleep(delay)
                    continue  # Retry

                return response

            except (aiohttp.ClientError, asyncio.TimeoutError) as e:
                self.error_count += 1
                logger.warning(
                    f"Request failed [{method} {url}] (Attempt {attempt+1}/{self.config.max_retries+1}): {e}"
                )

                if attempt < self.config.max_retries:
                    # Exponential backoff
                    wait_time = self.config.retry_delay * (2**attempt)
                    await asyncio.sleep(wait_time)
                else:
                    break

        logger.error(f"Request permanently failed for {url} after {self.config.max_retries + 1} attempts.")
        return None

    async def _send(self, method: str, url: str, kwargs: dict[str, Any]) -> aiohttp.ClientResponse:
        """Send one logical request, following redirects one hop at a time.

        aiohttp's own redirect handling cannot be used here: it would follow a
        Location header to any host, and it forwards every header except
        Authorization. Each hop is therefore checked against the bound scope, and
        credentials are dropped once a redirect leaves the site (the target and its
        www twin), downgrades https to http, or moves to another port. An off-scope
        or over-limit redirect returns the 3xx response itself.
        """
        assert self.session is not None
        opts = dict(kwargs)
        proxy = getattr(self.config, "proxy", None)
        if proxy:
            opts.setdefault("proxy", proxy)
        follow = bool(opts.pop("allow_redirects", True))
        max_hops = int(opts.pop("max_redirects", self.config.max_redirects) or 0)
        current_method = method.upper()
        current_url = url
        start_host = (urlparse(url).hostname or "").lower()
        credentials_dropped = False

        hop = 0
        while True:
            # Every request on the wire waits its turn: retries and redirect hops
            # included, so a program's rate ceiling covers all of them.
            await self.rate_limiter.wait()
            async with self.session.request(current_method, current_url, allow_redirects=False, **opts) as response:
                # Read now so the connection returns to the pool; the body stays cached.
                await response.read()

            if not follow or response.status not in REDIRECT_STATUSES:
                return response
            location = response.headers.get("Location")
            if not location or hop >= max_hops:
                return response

            next_url = urljoin(str(response.url), location)
            if urlparse(next_url).scheme not in ("http", "https"):
                return response
            if not self.is_in_scope(next_url) and not self._admit_redirect_alias(next_url):
                self._note_blocked(next_url)
                return response

            # Same method rewriting browsers and aiohttp apply.
            if (response.status == 303 and current_method != "HEAD") or (
                response.status in (301, 302) and current_method == "POST"
            ):
                current_method = "GET"
                opts.pop("data", None)
                opts.pop("json", None)
                opts["headers"] = _without_headers(opts.get("headers"), {"content-length", "content-type"})

            next_host = (urlparse(next_url).hostname or "").lower()
            same_site = next_host == start_host or {next_host, start_host} <= {
                self._scope_host or "",
                *self._alias_hosts,
            }
            here, there = urlparse(current_url), urlparse(next_url)
            downgrade = here.scheme == "https" and there.scheme == "http"
            port_moved = here.scheme == there.scheme and _effective_port(here) != _effective_port(there)
            if not credentials_dropped and (not same_site or downgrade or port_moved):
                opts["headers"] = _without_headers(
                    opts.get("headers"),
                    {"authorization", "cookie", "proxy-authorization"} | {k.lower() for k in self._auth_headers},
                )
                credentials_dropped = True

            current_url = next_url
            hop += 1

    # Helper methods for cleaner API
    async def get(self, url: str, **kwargs) -> aiohttp.ClientResponse | None:
        return await self.request("GET", url, **kwargs)

    async def post(self, url: str, **kwargs) -> aiohttp.ClientResponse | None:
        return await self.request("POST", url, **kwargs)

    async def head(self, url: str, **kwargs) -> aiohttp.ClientResponse | None:
        return await self.request("HEAD", url, **kwargs)

    async def get_stats(self) -> dict[str, Any]:
        """Compile client performance metrics."""
        success_rate = 0.0
        if self.request_count > 0:
            success_rate = ((self.request_count - self.error_count) / self.request_count) * 100

        return {
            "total_requests": self.request_count,
            "error_count": self.error_count,
            "retry_count": self.retry_count,
            "success_rate": round(success_rate, 2),
            "stealth_active": self.stealth_mode,
        }
