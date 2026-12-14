"""
Cryptographic licensing and module tier gating for SENTINEL.

Defensive, passive reconnaissance, configuration, and Blue Team modules are
open and require no license. Active / offensive vulnerability assessment
modules (injection, exploitation probes, credential testing, active brute-force,
and external offensive wrappers) require a valid Ed25519-signed license issued
to an authorized cybersecurity professional.
"""

from __future__ import annotations

import base64
import contextlib
import json
import logging
import os
import uuid
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from ..exceptions import LicenseError

logger = logging.getLogger(__name__)

LICENSE_PREFIX = "SENTINEL-LIC-V1"

# Passive, posture, configuration, and defensive modules — always available without a license.
DEFENSIVE_MODULES: frozenset[str] = frozenset(
    {
        "recon_scanner",
        "subdomain_scanner",
        "headers_scanner",
        "cors_scanner",
        "misconfig",
        "security_txt_scanner",
        "robots_scanner",
        "js_secrets_scanner",
        "waf_detector",
        "cloud_scanner",
        "dependency_scanner",
        "supply_chain_scanner",
        "logging_scanner",
        "exception_scanner",
        "csrf_scanner",
        "open_redirect",
        "jwt_scanner",
        "graphql_scanner",
        "wordlist_builder",
        "ai_surface_scanner",
        "email_security",
    }
)

# Active / offensive testing modules — strictly require a valid signed license.
OFFENSIVE_MODULES: frozenset[str] = frozenset(
    {
        "sqli_scanner",
        "xss_scanner",
        "cmd_injection",
        "ssrf_scanner",
        "xxe_scanner",
        "ssti_scanner",
        "lfi_scanner",
        "deserialization",
        "ssi_scanner",
        "proto_pollution",
        "webshell_scanner",
        "race_condition",
        "credential_scanner",
        "ldap_ad_scanner",
        "auth_scanner",
        "broken_access_control",
        "directory_scanner",
        "port_scanner",
        "nmap_scanner",
        "gobuster_scanner",
        "nikto_scanner",
        "rate_limit_scanner",
        "recursive_scanner",
        "protocol_scanner",
        "sse_scanner",
        "grpc_scanner",
        "websocket_scanner",
        "mobile_api_scanner",
        "api_scanner",
        "nuclei_scanner",
        "ffuf_scanner",
        "active_posture_scanner",
        "nosqli_scanner",
        "crlf_scanner",
        "mass_assignment",
        "request_smuggling",
        "subdomain_takeover",
        "idor_scanner",
        "bola_scanner",
        "blind_xss",
        "cache_poisoning",
        "oauth_scanner",
    }
)

OFFENSIVE_TOOLS: frozenset[str] = frozenset({"nmap", "gobuster", "nikto", "nuclei", "ffuf"})

VALID_LICENSE_TIERS: frozenset[str] = frozenset({"offensive", "enterprise"})


def is_offensive_module(module_id: str) -> bool:
    """Return True if the module performs active/offensive assessment and requires a license."""
    return module_id in OFFENSIVE_MODULES


def get_module_tier(module_id: str) -> str:
    """Return 'offensive' or 'defensive' for a registered module ID."""
    return "offensive" if is_offensive_module(module_id) else "defensive"


def filter_offensive_modules(module_ids: Iterable[str]) -> list[str]:
    """Return the subset of module IDs that require an offensive license."""
    return [mid for mid in module_ids if is_offensive_module(mid)]


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def _domain_matches(host: str, pattern: str) -> bool:
    host = host.lower().rstrip(".")
    pattern = pattern.strip().lower().rstrip(".")
    if not pattern:
        return False
    if pattern.startswith("*."):
        base = pattern[2:]
        return host == base or host.endswith("." + base)
    return host == pattern


@dataclass
class LicenseInfo:
    """Verified license metadata."""

    license_id: str
    holder_name: str
    holder_email: str
    organization: str
    tier: str
    issued_at: datetime
    expires_at: datetime
    issuer: str = "SENTINEL Security Authority"
    allowed_domains: list[str] = field(default_factory=list)

    @property
    def is_expired(self) -> bool:
        return datetime.now(UTC) >= self.expires_at

    @property
    def days_remaining(self) -> int:
        delta = self.expires_at - datetime.now(UTC)
        return max(0, delta.days)

    def allows_target(self, target_url: str) -> bool:
        """Check if target_url is permitted by the license's allowed_domains (empty = unrestricted)."""
        if not self.allowed_domains:
            return True
        parsed = urlparse(target_url if "://" in target_url else f"https://{target_url}")
        host = (parsed.hostname or "").lower().rstrip(".")
        if not host:
            return False
        return any(_domain_matches(host, pattern) for pattern in self.allowed_domains)

    def covers_domain_tree(self, domain: str) -> bool:
        """True when the license allows ``domain`` and every host under it.

        Scope domains admit subdomains, so only a wildcard pattern (or an
        unrestricted license) can cover one.
        """
        if not self.allowed_domains:
            return True
        base = domain.strip().lower().lstrip("*").lstrip(".").rstrip(".")
        if not base:
            return False
        for pattern in self.allowed_domains:
            pattern = pattern.strip().lower().rstrip(".")
            if pattern.startswith("*."):
                root = pattern[2:]
                if base == root or base.endswith("." + root):
                    return True
        return False

    def to_dict(self) -> dict[str, Any]:
        return {
            "license_id": self.license_id,
            "holder_name": self.holder_name,
            "holder_email": self.holder_email,
            "organization": self.organization,
            "tier": self.tier,
            "issuer": self.issuer,
            "allowed_domains": list(self.allowed_domains),
            "issued_at": self.issued_at.isoformat(),
            "expires_at": self.expires_at.isoformat(),
            "days_remaining": self.days_remaining,
            "expired": self.is_expired,
        }


def generate_keypair() -> tuple[bytes, bytes]:
    """Generate a new Ed25519 (private_pem, public_pem) keypair for license issuance."""
    private_key = Ed25519PrivateKey.generate()
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return private_pem, public_pem


def issue_license(
    private_key_pem: bytes | str,
    holder_name: str,
    holder_email: str,
    organization: str,
    expires_days: int = 365,
    allowed_domains: list[str] | None = None,
    tier: str = "offensive",
    issuer: str = "SENTINEL Security Authority",
    license_id: str | None = None,
) -> str:
    """Sign and issue a portable Ed25519 license token for an authorized professional."""
    if tier not in VALID_LICENSE_TIERS:
        raise ValueError(f"Invalid license tier '{tier}'. Must be one of: {sorted(VALID_LICENSE_TIERS)}")
    if not holder_name.strip() or not holder_email.strip():
        raise ValueError("holder_name and holder_email are required")
    if expires_days <= 0:
        raise ValueError("expires_days must be positive")

    pem_bytes = private_key_pem.encode("utf-8") if isinstance(private_key_pem, str) else private_key_pem
    private_key = serialization.load_pem_private_key(pem_bytes, password=None)
    if not isinstance(private_key, Ed25519PrivateKey):
        raise ValueError("Private key must be an Ed25519 key")

    now = datetime.now(UTC)
    payload = {
        "v": 1,
        "license_id": license_id or f"LIC-{uuid.uuid4().hex[:12].upper()}",
        "holder_name": holder_name.strip(),
        "holder_email": holder_email.strip().lower(),
        "organization": organization.strip() or "Independent",
        "tier": tier,
        "issuer": issuer.strip() or "SENTINEL Security Authority",
        "allowed_domains": [d.strip().lower() for d in (allowed_domains or []) if d.strip()],
        "issued_at": now.isoformat(),
        "expires_at": (now + timedelta(days=expires_days)).isoformat(),
    }

    payload_bytes = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    signature = private_key.sign(payload_bytes)
    return f"{LICENSE_PREFIX}.{_b64url_encode(payload_bytes)}.{_b64url_encode(signature)}"


def verify_license_token(
    token: str,
    public_key_pem: bytes | str,
    revoked_ids: set[str] | None = None,
    target_url: str | None = None,
) -> LicenseInfo:
    """Verify an Ed25519-signed SENTINEL license token and return its LicenseInfo."""
    if not token or not isinstance(token, str):
        raise LicenseError("No offensive license token provided.")

    parts = token.strip().split(".")
    if len(parts) != 3 or parts[0] != LICENSE_PREFIX:
        raise LicenseError("Invalid license format. Expected SENTINEL-LIC-V1.<payload>.<signature>.")

    try:
        payload_bytes = _b64url_decode(parts[1])
        signature = _b64url_decode(parts[2])
    except Exception as exc:
        raise LicenseError("Malformed license encoding.") from exc

    pem_bytes = public_key_pem.encode("utf-8") if isinstance(public_key_pem, str) else public_key_pem
    try:
        public_key = serialization.load_pem_public_key(pem_bytes)
    except Exception as exc:
        raise LicenseError("Invalid license public key configuration.") from exc

    if not isinstance(public_key, Ed25519PublicKey):
        raise LicenseError("License public key must be an Ed25519 key.")

    try:
        public_key.verify(signature, payload_bytes)
    except InvalidSignature as exc:
        raise LicenseError("License signature verification failed. Token is forged or corrupted.") from exc

    try:
        payload = json.loads(payload_bytes.decode("utf-8"))
        info = LicenseInfo(
            license_id=str(payload["license_id"]),
            holder_name=str(payload["holder_name"]),
            holder_email=str(payload["holder_email"]),
            organization=str(payload.get("organization", "")),
            tier=str(payload["tier"]),
            issuer=str(payload.get("issuer", "SENTINEL Security Authority")),
            allowed_domains=list(payload.get("allowed_domains", [])),
            issued_at=datetime.fromisoformat(payload["issued_at"]),
            expires_at=datetime.fromisoformat(payload["expires_at"]),
        )
    except (KeyError, ValueError, TypeError) as exc:
        raise LicenseError("License payload is missing required fields or has invalid timestamps.") from exc

    if info.tier not in VALID_LICENSE_TIERS:
        raise LicenseError(f"License tier '{info.tier}' does not grant offensive module access.")

    if revoked_ids and info.license_id in revoked_ids:
        raise LicenseError(f"License '{info.license_id}' has been revoked.")

    if info.is_expired:
        raise LicenseError(f"License '{info.license_id}' expired on {info.expires_at.date().isoformat()}.")

    if target_url and not info.allows_target(target_url):
        raise LicenseError(
            f"Target '{target_url}' is outside the authorized scope of license '{info.license_id}' "
            f"(allowed: {', '.join(info.allowed_domains)})."
        )

    return info


class LicenseManager:
    """
    Loads, verifies, persists, and enforces SENTINEL offensive licenses.

    Public key search order:
      1. Explicit `public_key_pem` argument
      2. `SENTINEL_LICENSE_PUBLIC_KEY` env var (raw PEM or file path)
      3. `config/license_public.pem`
      4. `~/.sentinel/license_public.pem`

    License token search order:
      1. Explicit `license_token` argument
      2. `SENTINEL_LICENSE_KEY` env var
      3. `SENTINEL_LICENSE_FILE` env var (file path)
      4. `config/sentinel.lic`
      5. `~/.sentinel/license.lic`
    """

    def __init__(
        self,
        public_key_pem: bytes | str | None = None,
        license_token: str | None = None,
        license_file: str | Path | None = None,
        revocation_file: str | Path | None = None,
    ) -> None:
        self._explicit_public_key = public_key_pem
        self._explicit_token = license_token
        self._explicit_license_file = Path(license_file) if license_file else None
        self._revocation_file = Path(revocation_file) if revocation_file else None

    def _default_license_path(self) -> Path:
        if self._explicit_license_file:
            return self._explicit_license_file
        env_file = os.getenv("SENTINEL_LICENSE_FILE")
        if env_file:
            return Path(env_file)
        return Path("config/sentinel.lic")

    def _default_revocation_path(self) -> Path:
        if self._revocation_file:
            return self._revocation_file
        env_file = os.getenv("SENTINEL_REVOKED_LICENSES_FILE")
        if env_file:
            return Path(env_file)
        return Path("config/revoked_licenses.json")

    def _load_public_key_pem(self) -> bytes | None:
        if self._explicit_public_key:
            return (
                self._explicit_public_key.encode("utf-8")
                if isinstance(self._explicit_public_key, str)
                else self._explicit_public_key
            )

        env_val = os.getenv("SENTINEL_LICENSE_PUBLIC_KEY", "").strip()
        if env_val:
            if "BEGIN PUBLIC KEY" in env_val:
                return env_val.replace("\\n", "\n").encode("utf-8")
            p = Path(env_val)
            if p.is_file():
                return p.read_bytes()

        for candidate in (Path("config/license_public.pem"), Path.home() / ".sentinel" / "license_public.pem"):
            if candidate.is_file():
                return candidate.read_bytes()

        return None

    def _load_license_token(self) -> str | None:
        if self._explicit_token:
            return self._explicit_token.strip()

        env_token = os.getenv("SENTINEL_LICENSE_KEY", "").strip()
        if env_token:
            return env_token

        candidates: list[Path] = []
        if self._explicit_license_file:
            candidates.append(self._explicit_license_file)
        env_file = os.getenv("SENTINEL_LICENSE_FILE")
        if env_file:
            candidates.append(Path(env_file))
        candidates.extend([Path("config/sentinel.lic"), Path.home() / ".sentinel" / "license.lic"])

        for path in candidates:
            if path.is_file():
                content = path.read_text(encoding="utf-8").strip()
                if content:
                    return content
        return None

    def load_revoked_ids(self) -> set[str]:
        path = self._default_revocation_path()
        if not path.is_file():
            return set()
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, list):
                return {str(item["license_id"] if isinstance(item, dict) else item) for item in data}
            if isinstance(data, dict) and isinstance(data.get("revoked"), list):
                return {str(item["license_id"] if isinstance(item, dict) else item) for item in data["revoked"]}
        except (OSError, json.JSONDecodeError, KeyError) as exc:
            logger.warning("Failed to read revocation list %s: %s", path, exc)
        return set()

    def revoke_license(self, license_id: str, reason: str = "Revoked by administrator") -> None:
        """Add a license ID to the local revocation list."""
        path = self._default_revocation_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        entries: list[dict[str, Any]] = []
        if path.is_file():
            try:
                raw = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(raw, dict) and isinstance(raw.get("revoked"), list):
                    entries = raw["revoked"]
                elif isinstance(raw, list):
                    entries = raw
            except (OSError, json.JSONDecodeError):
                entries = []

        if not any(isinstance(e, dict) and e.get("license_id") == license_id for e in entries):
            entries.append(
                {
                    "license_id": license_id,
                    "reason": reason,
                    "revoked_at": datetime.now(UTC).isoformat(),
                }
            )
        path.write_text(json.dumps({"revoked": entries}, indent=2), encoding="utf-8")

    def verify(self, token: str | None = None, target_url: str | None = None) -> LicenseInfo:
        """Verify the active (or supplied) offensive license."""
        pub_pem = self._load_public_key_pem()
        if not pub_pem:
            raise LicenseError(
                "Offensive license authority public key is not configured. "
                "Place the issuer public key at config/license_public.pem or set SENTINEL_LICENSE_PUBLIC_KEY."
            )

        raw_token = token.strip() if token else self._load_license_token()
        if not raw_token:
            raise LicenseError(
                "An authorized offensive license is required to run active attack modules. "
                "Defensive and Blue Team modules remain available without a license."
            )

        revoked = self.load_revoked_ids()
        return verify_license_token(raw_token, pub_pem, revoked_ids=revoked, target_url=target_url)

    def get_status(self) -> dict[str, Any]:
        """Return non-throwing status dictionary for UI, API, and CLI display."""
        pub_configured = self._load_public_key_pem() is not None
        try:
            info = self.verify()
            return {
                "licensed": True,
                "public_key_configured": pub_configured,
                "reason": "Active offensive license verified.",
                **info.to_dict(),
            }
        except LicenseError as exc:
            return {
                "licensed": False,
                "public_key_configured": pub_configured,
                "reason": exc.message,
                "license_id": None,
                "holder_name": None,
                "holder_email": None,
                "organization": None,
                "tier": "defensive-only",
                "allowed_domains": [],
                "expires_at": None,
                "days_remaining": 0,
            }

    def activate(self, token: str, save_path: Path | None = None) -> LicenseInfo:
        """Verify and persist an offensive license token locally."""
        info = self.verify(token=token)
        target_path = save_path or self._default_license_path()
        target_path.parent.mkdir(parents=True, exist_ok=True)
        target_path.write_text(token.strip() + "\n", encoding="utf-8")
        with contextlib.suppress(OSError):
            os.chmod(target_path, 0o600)
        self._explicit_token = token.strip()
        return info

    def deactivate(self) -> bool:
        """Remove the locally stored license token."""
        self._explicit_token = None
        path = self._default_license_path()
        if path.is_file():
            path.unlink()
            return True
        return False

    def require_offensive_license(self, module_ids: Iterable[str], target_url: str | None = None) -> LicenseInfo | None:
        """
        Enforce offensive licensing for a requested set of modules.

        Returns None when only defensive modules are requested.
        Returns verified LicenseInfo when offensive modules are authorized.
        Raises LicenseError if any offensive module is requested without a valid license.
        """
        offensive = filter_offensive_modules(module_ids)
        if not offensive:
            return None

        try:
            return self.verify(target_url=target_url)
        except LicenseError as exc:
            raise LicenseError(
                f"{exc.message} Blocked offensive modules: {', '.join(offensive)}",
                context={"blocked_modules": offensive},
            ) from exc

    def require_offensive_tool(self, tool_name: str, target_url: str | None = None) -> LicenseInfo | None:
        """Enforce offensive licensing for external offensive tools (nmap, gobuster, nikto)."""
        if tool_name.lower() not in OFFENSIVE_TOOLS:
            return None
        try:
            return self.verify(target_url=target_url)
        except LicenseError as exc:
            raise LicenseError(
                f"{exc.message} Blocked offensive tool: {tool_name}",
                context={"blocked_tool": tool_name},
            ) from exc


_global_license_manager: LicenseManager | None = None


def get_license_manager() -> LicenseManager:
    """Return the singleton LicenseManager instance."""
    global _global_license_manager
    if _global_license_manager is None:
        _global_license_manager = LicenseManager()
    return _global_license_manager
