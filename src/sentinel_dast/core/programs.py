"""
Bug bounty program scope — what a program says you may test, enforced locally.

A bounty engagement has rules before it has a target: which domains, which
wildcards, what is explicitly out of scope, sometimes which requests must carry
a header that identifies you. Keeping that in a file and checking every URL
against it is what stops a scan from spending requests on a host the program
excluded, and what makes a report defensible ("all findings are in scope").

Files live at ``config/programs/<id>.yml``. The format is intentionally small:

    id: optus
    name: Optus Managed Bug Bounty
    platform: bugcrowd
    reward: {min: 150, max: 5000, currency: USD}
    scope:
      domains: [optus.com.au]
      wildcards: ["*.optus.com.au"]
      urls: ["https://api.optus.com.au/v2"]
      ips: []
    exclusions: ["status.optus.com.au", "*.internal.optus.com.au"]
    required_headers: {X-Bug-Bounty: "handle"}
    notes: "..."
"""

from __future__ import annotations

import ipaddress
import logging
import re
import socket
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

logger = logging.getLogger(__name__)

PROGRAM_DIR = Path("config/programs")
_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,48}$")
_HOST_RE = re.compile(r"^(\*\.)?[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$")
_IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")

PLATFORMS = ("bugcrowd", "hackerone", "intigriti", "yeswehack", "self-hosted", "unknown")


class ProgramError(ValueError):
    """Raised when a program file is missing or malformed."""


def _clean_host(value: str) -> str:
    """Normalise a host or pattern: lower-case, no scheme, no trailing dot or slash."""
    text = str(value).strip().lower()
    text = re.sub(r"^https?://", "", text)
    text = text.split("/", 1)[0].split(":", 1)[0]
    return text.rstrip(".")


def _network(value: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    """A CIDR range or single address (``10.0.0.0/8``, ``192.0.2.7``, ``2001:db8::/32``), else None."""
    text = str(value).strip()
    if "/" not in text and not _IP_RE.match(text) and ":" not in text:
        return None
    try:
        return ipaddress.ip_network(text, strict=False)
    except ValueError:
        return None


def _address(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return _canonical(ipaddress.ip_address(host.strip("[]")))
    except ValueError:
        return None


def _target_host(target: str) -> str:
    """Host of a URL or bare host, keeping IPv6 literals intact."""
    text = str(target).strip()
    if "://" in text:
        parsed = urlparse(text)
        return (parsed.hostname or "").lower().rstrip(".")
    if text.startswith("[") and "]" in text:
        return text[1 : text.index("]")].lower()
    if _address(text) is not None:
        return text.lower()
    return _clean_host(text)


_RESOLVE_TTL = 60.0
_RESOLVE_MAX = 2048
_resolve_cache: dict[str, tuple[float, tuple[str, ...]]] = {}


def _resolve(host: str) -> tuple[str, ...]:
    """Every address a hostname resolves to, cached for a minute; empty on failure.

    This is the pre-flight check. The HTTP client's resolver applies the same
    ranges at connection time, so a name that re-resolves later is still caught.
    """
    now = time.monotonic()
    cached = _resolve_cache.get(host)
    if cached and cached[0] > now:
        return cached[1]
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
        addresses = tuple(dict.fromkeys(str(info[4][0]) for info in infos))
    except (OSError, UnicodeError):
        addresses = ()
    if len(_resolve_cache) >= _RESOLVE_MAX:
        _resolve_cache.clear()
    _resolve_cache[host] = (now + _RESOLVE_TTL, addresses)
    return addresses


def _canonical(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """The IPv4 address an IPv6 form embeds (::ffff:a.b.c.d, 6to4, Teredo), else the address itself."""
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return ip.ipv4_mapped
        if ip.sixtofour is not None:
            return ip.sixtofour
        if ip.teredo is not None:
            return ip.teredo[1]
    return ip


_CIDR_PREFIX_RE = re.compile(r"^\s*\[?[0-9a-fA-F:.]+\]?\s*/")
_IPV4_DASH_RE = re.compile(r"^\s*[\d.]+\s*-\s*[\d.]+\s*$")
_IPV6_LIKE_RE = re.compile(r"^\s*\[?[0-9a-fA-F:]+\]?\s*(-\s*\[?[0-9a-fA-F:]+\]?\s*)?$")
_DOTTED_DIGITS_RE = re.compile(r"^\s*[\d.]+\s*$")


def _looks_like_range(value: str) -> bool:
    """Written as an address or range (CIDR, a-b, IPv6, dotted digits), so it must
    parse as one rather than pass as a host name. Host names never match."""
    text = str(value)
    return bool(
        _CIDR_PREFIX_RE.match(text)
        or _IPV4_DASH_RE.match(text)
        or (":" in text and _IPV6_LIKE_RE.match(text))
        or _DOTTED_DIGITS_RE.match(text)
    )


def _networks(value: str) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """CIDR, single address or a dash range (10.0.0.1-10.0.0.50) as networks; [] if none."""
    text = str(value).strip()
    network = _network(text)
    if network is not None:
        return [network]
    if "-" in text and "/" not in text:
        first, _, last = (part.strip().strip("[]") for part in text.partition("-"))
        try:
            start, end = ipaddress.ip_address(first), ipaddress.ip_address(last)
        except ValueError:
            return []
        if isinstance(start, ipaddress.IPv4Address) and isinstance(end, ipaddress.IPv4Address) and start <= end:
            return list(ipaddress.summarize_address_range(start, end))
        if isinstance(start, ipaddress.IPv6Address) and isinstance(end, ipaddress.IPv6Address) and start <= end:
            return list(ipaddress.summarize_address_range(start, end))
        return []
    return []


def _ip_entry(value: object) -> str:
    return str(value).strip()


def _ipv4_of_mapped_network(
    network: ipaddress.IPv4Network | ipaddress.IPv6Network,
) -> ipaddress.IPv4Network | None:
    """``::ffff:10.0.0.0/104`` as ``10.0.0.0/8``; None for anything else."""
    if isinstance(network, ipaddress.IPv6Network) and network.prefixlen >= 96:
        mapped = network.network_address.ipv4_mapped
        if mapped is not None:
            return ipaddress.ip_network(f"{mapped}/{network.prefixlen - 96}", strict=False)  # type: ignore[return-value]
    return None


def _valid_host(value: str) -> bool:
    if not value or " " in value:
        return False
    if _IP_RE.match(value):
        return True
    return bool(_HOST_RE.match(value))


@dataclass
class Scope:
    """What a program allows."""

    domains: list[str] = field(default_factory=list)
    wildcards: list[str] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    ips: list[str] = field(default_factory=list)

    def normalised(self) -> Scope:
        return Scope(
            domains=sorted({_clean_host(d) for d in self.domains if d}),
            wildcards=sorted({_clean_host(w) for w in self.wildcards if w}),
            urls=sorted({u.strip() for u in self.urls if u.strip()}),
            ips=sorted({_ip_entry(n) for i in self.ips if str(i).strip() for n in (_networks(i) or [str(i).strip()])}),
        )

    @property
    def is_empty(self) -> bool:
        return not (self.domains or self.wildcards or self.urls or self.ips)

    def hosts(self) -> list[str]:
        """Every literal host in scope (wildcards stripped), for DNS/HTTP probing."""
        out: list[str] = []
        for item in self.domains:
            out.append(item)
        for pattern in self.wildcards:
            out.append(pattern)
        for url in self.urls:
            host = _clean_host(url)
            if host:
                out.append(host)
        return list(dict.fromkeys(out))

    def to_dict(self) -> dict[str, Any]:
        return {
            "domains": list(self.domains),
            "wildcards": list(self.wildcards),
            "urls": list(self.urls),
            "ips": list(self.ips),
        }


def host_matches(pattern: str, host: str) -> bool:
    """Match a host against a scope pattern (exact, wildcard, or bare IP)."""
    host = _clean_host(host)
    pattern = _clean_host(pattern)
    if not host or not pattern:
        return False
    if pattern.startswith("*."):
        base = pattern[2:]
        return host == base or host.endswith("." + base)
    return host == pattern


@dataclass
class Program:
    """One bug bounty program and its rules."""

    id: str
    name: str
    platform: str = "unknown"
    url: str = ""
    reward_min: float = 0.0
    reward_max: float = 0.0
    currency: str = "USD"
    tier: str = "standard"
    scope: Scope = field(default_factory=Scope)
    exclusions: list[str] = field(default_factory=list)
    required_headers: dict[str, str] = field(default_factory=dict)
    # The program's request ceiling in requests per second (0: none stated).
    rate_limit: float = 0.0
    notes: str = ""
    source_path: str = ""

    # ── Scope evaluation ────────────────────────────────────────────
    def allows(self, target: str) -> tuple[bool, str]:
        """
        Return ``(in_scope, reason)`` for a URL or hostname.

        Exclusions win over a wildcard that covers the same host. Excluded CIDR
        ranges are checked last, and only for a host already in scope, so a name
        outside the program is never looked up.
        """
        host = _target_host(target)
        if not host:
            return False, "target has no host"

        for pattern in self.exclusions:
            if _network(pattern) is None and host_matches(pattern, host):
                return False, f"{host} is explicitly excluded by the program ({pattern})"

        address = _address(host)
        in_scope, reason = self._scope_match(host, address)
        if not in_scope:
            return False, reason

        if self.excluded_ranges():
            # A hostname is checked by what it resolves to. If it does not resolve,
            # the request could not be sent anyway, and refusing is the safe answer.
            addresses = [str(address)] if address is not None else list(_resolve(host))
            if not addresses:
                return False, f"{host} does not resolve, so the program's excluded ranges cannot be checked"
            if not all(self.address_allowed(value) for value in addresses):
                return False, f"{host} resolves into a range the program excludes"
        return True, reason

    def _scope_match(
        self, host: str, address: ipaddress.IPv4Address | ipaddress.IPv6Address | None
    ) -> tuple[bool, str]:
        for pattern in self.scope.wildcards:
            if host_matches(pattern, host):
                return True, f"{host} matches wildcard {pattern}"
        for domain in self.scope.domains:
            if host_matches(domain, host):
                return True, f"{host} matches domain {domain}"
        if address is not None:
            for entry in self.scope.ips:
                listed = _network(entry)
                if listed is not None and address in listed:
                    return True, f"{host} is inside the listed range {entry}"
        for url in self.scope.urls:
            if _clean_host(url) == host:
                return True, f"{host} is a listed URL host"
        if self.scope.is_empty:
            return False, "program defines no scope"
        return False, f"{host} is outside the program scope"

    def excluded_ranges(self) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
        ranges: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        for entry in self.exclusions:
            for network in _networks(entry):
                ranges.append(network)
                mapped = _ipv4_of_mapped_network(network)
                if mapped is not None:
                    ranges.append(mapped)
        return ranges

    def address_allowed(self, value: str) -> bool:
        """False when an IP address, as given or as the IPv4 address it embeds, is in an excluded range."""
        try:
            raw = ipaddress.ip_address(str(value).split("%", 1)[0])
        except ValueError:
            return False
        candidates = {raw, _canonical(raw)}
        return not any(c.version == n.version and c in n for c in candidates for n in self.excluded_ranges())

    def scope_domains_for_scanner(self) -> list[str]:
        """Extra domains the HTTP client may follow, in its ``*.example.com`` form."""
        extra: list[str] = []
        for domain in self.scope.domains:
            extra.append(domain)
        for wildcard in self.scope.wildcards:
            extra.append(wildcard)
        # Exclusions and exact-host domains are enforced separately: the scan CLI
        # installs ``Program.allows`` as the HTTP client's scope filter, and
        # findings are re-checked against it before they are reported.
        return list(dict.fromkeys(extra))

    def is_excluded(self, target: str) -> bool:
        allowed, reason = self.allows(target)
        return not allowed and ("exclude" in reason or "does not resolve" in reason)

    # ── Serialisation ───────────────────────────────────────────────
    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "platform": self.platform,
            "url": self.url,
            "reward": {"min": self.reward_min, "max": self.reward_max, "currency": self.currency},
            "tier": self.tier,
            "scope": self.scope.to_dict(),
            "exclusions": list(self.exclusions),
            "required_headers": dict(self.required_headers),
            "rate_limit": self.rate_limit,
            "notes": self.notes,
            "source_path": self.source_path,
        }

    def to_yaml_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "id": self.id,
            "name": self.name,
            "platform": self.platform,
            "reward": {"min": self.reward_min, "max": self.reward_max, "currency": self.currency},
            "scope": self.scope.to_dict(),
        }
        if self.url:
            payload["url"] = self.url
        if self.tier != "standard":
            payload["tier"] = self.tier
        if self.exclusions:
            payload["exclusions"] = list(self.exclusions)
        if self.required_headers:
            payload["required_headers"] = dict(self.required_headers)
        if self.rate_limit:
            payload["rate_limit"] = self.rate_limit
        if self.notes:
            payload["notes"] = self.notes
        return payload

    def describe(self) -> str:
        return (
            f"{self.name} ({self.platform}) · {len(self.scope.domains)} domain(s), "
            f"{len(self.scope.wildcards)} wildcard(s), {len(self.exclusions)} exclusion(s)"
        )


_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,100}$")
# Headers a program file must never set: they decide where a request goes, how
# it is framed or whose session it carries.
_FORBIDDEN_HEADERS = {
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "upgrade",
    "te",
    "trailer",
    "cookie",
    "authorization",
    "forwarded",
    "x-http-method-override",
    "x-rewrite-url",
    "x-method-override",
    "x-http-method",
    "x-real-ip",
    "x-client-ip",
    "true-client-ip",
    "cf-connecting-ip",
    "x-host",
    "x-original-host",
}
_FORBIDDEN_PREFIXES = ("proxy-", "x-forwarded-", "x-original-")

# Headers an import may apply without the operator: User-Agent and researcher
# identification headers. Anything else a platform or a brief asks for goes into
# the notes, because a denylist cannot know every header a proxy trusts.
_IMPORT_HEADER_RE = re.compile(
    r"^(?:user-agent|x-(?:[a-z0-9-]*-)?(?:bug-?bounty|hackerone|h1|intigriti|bugcrowd|yeswehack|ywh|"
    r"researcher|hacker|pentest|security-research|program|engagement|test-?run|tester|scanner|audit)"
    r"(?:-[a-z0-9-]+)?)$",
    re.I,
)


def import_header_allowed(name: str, value: str) -> bool:
    """True for a header an import may apply as is (identification only)."""
    return not header_problem(name, value) and bool(_IMPORT_HEADER_RE.match(name))


def header_problem(name: str, value: str) -> str:
    """Why a required header cannot be applied, or "" when it can."""
    if not _HEADER_NAME_RE.match(name):
        return "not a valid header name"
    lowered = name.lower()
    if lowered in _FORBIDDEN_HEADERS or lowered.startswith(_FORBIDDEN_PREFIXES):
        return "this header changes routing, framing or identity and is not set from a program file"
    if any(ch in value for ch in "\r\n\x00"):
        return "the value contains a line break or NUL"
    return ""


def program_from_dict(raw: dict[str, Any], *, source_path: str = "") -> Program:
    """Build and validate a Program from parsed YAML/JSON."""
    if not isinstance(raw, dict):
        raise ProgramError("program file must contain a mapping")

    program_id = str(raw.get("id") or "").strip().lower()
    if not _ID_RE.match(program_id):
        raise ProgramError(f"invalid program id {program_id!r}: use lowercase letters, digits, - and _")

    name = str(raw.get("name") or "").strip()
    if not name:
        raise ProgramError("program needs a 'name'")

    scope_raw = raw.get("scope") or {}
    if not isinstance(scope_raw, dict):
        raise ProgramError("'scope' must be a mapping")

    scope = Scope(
        domains=[str(d) for d in (scope_raw.get("domains") or [])],
        wildcards=[str(w) for w in (scope_raw.get("wildcards") or [])],
        urls=[str(u) for u in (scope_raw.get("urls") or [])],
        ips=[str(i) for i in (scope_raw.get("ips") or [])],
    ).normalised()

    for item in [*scope.domains, *scope.wildcards]:
        if not _valid_host(item):
            raise ProgramError(f"invalid scope host {item!r}")
    for item in scope.ips:
        if _network(item) is None:
            raise ProgramError(f"invalid IP or CIDR range {item!r}")
    if scope.is_empty:
        raise ProgramError("program scope is empty: add domains, wildcards, urls or ips")

    reward = raw.get("reward") or {}
    if not isinstance(reward, dict):
        raise ProgramError("'reward' must be a mapping")
    reward_min = _number(reward.get("min"))
    reward_max = _number(reward.get("max"))
    if reward_max and reward_min > reward_max:
        raise ProgramError("reward.min is greater than reward.max")

    platform = str(raw.get("platform") or "unknown").lower()
    if platform not in PLATFORMS:
        platform = "unknown"

    headers = raw.get("required_headers") or {}
    if not isinstance(headers, dict):
        raise ProgramError("'required_headers' must be a mapping")
    for header_name, header_value in headers.items():
        problem = header_problem(str(header_name), str(header_value))
        if problem:
            raise ProgramError(f"required header {header_name!r}: {problem}")
    rate_limit = _number(raw.get("rate_limit"))
    if rate_limit < 0 or rate_limit > 1000:
        raise ProgramError("'rate_limit' must be between 0 and 1000 requests per second")

    exclusions: list[str] = []
    for entry in raw.get("exclusions") or []:
        if not str(entry).strip():
            continue
        networks = _networks(str(entry))
        if networks:
            # CIDR, single addresses and dash ranges become ipaddress networks; a
            # host is normalised (which would cut "10.0.0.0/8" to "10.0.0.0").
            exclusions.extend(str(n) for n in networks)
            continue
        if _looks_like_range(str(entry)):
            # "10.0.0.0/33" or "10.0.0.9-10.0.0.1" must not pass as a host name.
            raise ProgramError(f"invalid address range in exclusions: {entry!r}")
        exclusions.append(_clean_host(entry))
    for pattern in exclusions:
        if _network(pattern) is None and not _valid_host(pattern):
            raise ProgramError(f"invalid exclusion {pattern!r}")

    return Program(
        id=program_id,
        name=name,
        platform=platform,
        url=str(raw.get("url") or ""),
        reward_min=reward_min,
        reward_max=reward_max,
        currency=str(reward.get("currency") or "USD").upper(),
        tier=str(raw.get("tier") or "standard").lower(),
        scope=scope,
        exclusions=sorted(set(exclusions)),
        required_headers={str(k): str(v) for k, v in headers.items() if k},
        rate_limit=rate_limit,
        notes=str(raw.get("notes") or ""),
        source_path=source_path,
    )


def _number(value: Any) -> float:
    try:
        return float(value or 0)
    except (TypeError, ValueError):
        return 0.0


class ProgramStore:
    """Load and persist program files under ``config/programs``."""

    def __init__(self, directory: str | Path | None = None) -> None:
        self.directory = Path(directory) if directory else PROGRAM_DIR
        self._cache: dict[str, Program] = {}

    def path_for(self, program_id: str) -> Path:
        return self.directory / f"{program_id}.yml"

    def list_ids(self) -> list[str]:
        if not self.directory.is_dir():
            return []
        return sorted(path.stem for path in self.directory.glob("*.yml"))

    def load(self, program_id: str) -> Program:
        """Load one program, raising ProgramError when it is missing or broken."""
        program_id = program_id.strip().lower()
        if program_id in self._cache:
            return self._cache[program_id]

        path = self.path_for(program_id)
        if not path.is_file():
            available = ", ".join(self.list_ids()) or "none"
            raise ProgramError(f"program '{program_id}' not found in {self.directory} (have: {available})")

        try:
            import yaml
        except ImportError as exc:  # pragma: no cover - pyyaml is a dependency
            raise ProgramError("PyYAML is required to read program files") from exc

        try:
            raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        except (OSError, yaml.YAMLError) as exc:
            raise ProgramError(f"cannot read {path}: {exc}") from exc

        program = program_from_dict(raw, source_path=str(path))
        if program.id != program_id:
            raise ProgramError(f"{path} declares id '{program.id}' but is named '{program_id}'")
        self._cache[program_id] = program
        return program

    def load_all(self) -> list[Program]:
        programs: list[Program] = []
        for program_id in self.list_ids():
            try:
                programs.append(self.load(program_id))
            except ProgramError as exc:
                logger.warning("Skipping program %s: %s", program_id, exc)
        return programs

    def save(self, program: Program) -> Path:
        """Write a program, validating it first so a broken file never lands."""
        import yaml

        # Round-trip through the validator so on-disk files are always loadable.
        program_from_dict(program.to_yaml_dict())
        self.directory.mkdir(parents=True, exist_ok=True)
        path = self.path_for(program.id)
        path.write_text(yaml.safe_dump(program.to_yaml_dict(), sort_keys=False, allow_unicode=True), encoding="utf-8")
        self._cache[program.id] = program
        return path

    def delete(self, program_id: str) -> bool:
        path = self.path_for(program_id)
        self._cache.pop(program_id, None)
        if path.is_file():
            path.unlink()
            return True
        return False


def scope_hosts_from_url(url: str) -> str:
    """Host of a URL, for comparing findings against program scope."""
    parsed = urlparse(url if "://" in url else f"https://{url}")
    return (parsed.hostname or "").lower().rstrip(".")


__all__ = [
    "PLATFORMS",
    "Program",
    "ProgramError",
    "ProgramStore",
    "Scope",
    "host_matches",
    "program_from_dict",
    "scope_hosts_from_url",
]
