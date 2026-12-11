"""
OAuth 2.0 / OIDC flow engine.

Most OAuth findings are configuration, not injection, and each has a cheap
behavioural test:

  * ``redirect_uri`` accepted with an attacker host, a path suffix, or a
    subdomain prefix -> code/token leak.
  * ``state`` accepted when missing or reused -> CSRF on the callback.
  * ``response_type=token`` or ``code token`` -> implicit flow still enabled.
  * PKCE downgrade: ``code_challenge`` absent but still accepted.

The engine discovers the authorisation endpoint from the page (login buttons,
link hrefs) or the well-known document, then runs each test and reports what the
authorisation server actually did.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Callable
from typing import Any
from urllib.parse import parse_qs, quote, urlencode, urljoin, urlparse, urlunparse

from ..core.proof import Response, capture
from .base_scanner import BaseScanner, Vulnerability

logger = logging.getLogger(__name__)

AUTH_PATH_HINTS = (
    "/oauth/authorize",
    "/oauth2/authorize",
    "/authorize",
    "/oauth/authorise",
    "/connect/authorize",
    "/openid-connect/auth",
    "/dialog/oauth",
)
WELL_KNOWN = "/.well-known/openid-configuration"
ATTACKER = "attacker.example"


class OAuthScanner(BaseScanner):
    """Authorisation-endpoint configuration probes."""

    def __init__(self, config, http_client):
        super().__init__(config, http_client)
        self.name = "OAuthScanner"
        self.description = "OAuth 2.0/OIDC authorisation endpoint checks: redirect_uri, state, implicit flow, PKCE"
        self.version = "1.0.0"
        self.capabilities = [
            "redirect_uri bypass (host, suffix, prefix)",
            "state parameter enforcement",
            "Implicit flow acceptance",
            "PKCE downgrade",
            "OIDC discovery",
        ]

    async def scan(self, url: str, progress_callback: Callable | None = None) -> dict[str, Any]:
        """Locate the authorisation endpoint and run each configuration probe."""
        logger.info("OAuth scan starting for %s", url)
        findings: list[Vulnerability] = []

        try:
            self._update_progress(progress_callback, 10, "Locating OAuth endpoints")
            discovery = await self._discover(url)
            if discovery is None:
                return self._format_result("Clean", "No OAuth/OIDC endpoint found.", [], {"endpoints": []})

            authorize, client_id, redirect_uri, existing_state, pkce = discovery
            self._update_progress(progress_callback, 35, "Testing redirect_uri handling")
            findings.extend(await self._test_redirect_uri(authorize, client_id, redirect_uri))

            self._update_progress(progress_callback, 60, "Testing state enforcement")
            state_finding = await self._test_state(authorize, client_id, redirect_uri, existing_state)
            if state_finding:
                findings.append(state_finding)

            self._update_progress(progress_callback, 80, "Testing implicit flow and PKCE")
            findings.extend(await self._test_flows(authorize, client_id, redirect_uri, pkce))

            self._update_progress(progress_callback, 100, "completed")
            status = "Vulnerable" if findings else "Clean"
            return self._format_result(
                status,
                f"Authorisation endpoint: {authorize}. {len(findings)} configuration issue(s).",
                findings,
                {"authorize": authorize, "client_id": client_id, "redirect_uri": redirect_uri},
            )

        except Exception as exc:  # noqa: BLE001
            logger.exception("OAuth scan failed: %s", exc)
            return self._format_result("Error", f"Internal error: {exc}", [])

    # ── Discovery ────────────────────────────────────────────────────
    async def _discover(self, url: str) -> tuple[str, str, str, str, bool] | None:
        """Return (authorize_url, client_id, redirect_uri, state, pkce_present)."""
        parsed = urlparse(url)
        root = f"{parsed.scheme}://{parsed.netloc}"

        # 1. OIDC discovery document is the most reliable source.
        response = await capture(self.http_client, "GET", urljoin(root, WELL_KNOWN))
        if response.ok and "authorization_endpoint" in (response.body or ""):
            try:
                import json

                document = json.loads(response.body)
                authorize = str(document.get("authorization_endpoint") or "")
                if authorize:
                    return authorize, "", "", "", False
            except Exception:  # noqa: BLE001 - malformed JSON is not fatal
                pass

        # 2. An authorisation link in the page.
        page = await capture(self.http_client, "GET", url)
        body = page.body or ""
        for href in re.findall(r"""href=["']([^"']*(?:authorize|oauth|openid|connect)[^"']*)["']""", body, re.I):
            candidate = urljoin(url, href.replace("&amp;", "&"))
            found = self._from_authorize_url(candidate)
            if found:
                return found

        # 3. Conventional paths; first one that answers a bare request.
        for path in AUTH_PATH_HINTS:
            candidate = urljoin(root, path)
            response = await capture(self.http_client, "GET", candidate)
            if response.status in (200, 302, 400):
                found = self._from_authorize_url(candidate)
                if found:
                    return found
        return None

    @staticmethod
    def _from_authorize_url(candidate: str) -> tuple[str, str, str, str, bool] | None:
        parsed = urlparse(candidate)
        query = parse_qs(parsed.query)
        client_id = (query.get("client_id") or [""])[0]
        redirect_uri = (query.get("redirect_uri") or [""])[0]
        state = (query.get("state") or [""])[0]
        pkce = "code_challenge" in query
        if not client_id and not redirect_uri:
            return None
        return candidate, client_id, redirect_uri, state, pkce

    # ── Tests ────────────────────────────────────────────────────────
    async def _test_redirect_uri(self, authorize: str, client_id: str, redirect_uri: str) -> list[Vulnerability]:
        if not redirect_uri:
            return []
        host = urlparse(redirect_uri).hostname or ""
        variants = {
            "attacker_host": redirect_uri.replace(host, f"{ATTACKER}", 1),
            "suffix": f"{redirect_uri}.{ATTACKER}",
            "prefix": redirect_uri.replace(host, f"{ATTACKER}.{host}", 1),
            "path_suffix": f"{redirect_uri}/../{ATTACKER}",
        }

        findings: list[Vulnerability] = []
        for name, candidate in variants.items():
            if candidate == redirect_uri:
                continue
            location, status = await self._authorize(authorize, client_id, candidate)
            if not location or ATTACKER not in location:
                continue
            # Only a redirect that actually lands on the attacker host counts.
            if urlparse(location).hostname not in (ATTACKER, f"{ATTACKER}.{host}"):
                continue
            findings.append(
                self._create_vulnerability(
                    title=f"OAuth redirect_uri bypass ({name.replace('_', ' ')})",
                    description=(
                        f"The authorisation endpoint accepted redirect_uri {candidate!r} and redirected there "
                        f"with HTTP {status}. An attacker who controls {ATTACKER} receives the code/token."
                    ),
                    severity="high",
                    type="oauth_redirect_uri",
                    evidence={
                        "authorize": authorize,
                        "client_id": client_id,
                        "registered_redirect_uri": redirect_uri,
                        "accepted_redirect_uri": candidate,
                        "location": location,
                        "variant": name,
                        "oracle": "redirect_followed",
                    },
                    confidence="firm",
                    remediation=(
                        "Match redirect_uri exactly against the registered value (full string, not a prefix). "
                        "Reject values with extra path, suffix or subdomain."
                    ),
                )
            )
            break
        return findings

    async def _test_state(
        self, authorize: str, client_id: str, redirect_uri: str, existing_state: str
    ) -> Vulnerability | None:
        if not redirect_uri:
            return None
        location, status = await self._authorize(authorize, client_id, redirect_uri, state=None)
        if not location:
            return None
        # A missing state is only a problem when the server still issued a code.
        if "code=" not in location and "error=" in location:
            return None
        # ``state=`` with no value means the server echoed an empty parameter, which
        # is the same as not requiring one; only a real value counts as enforced.
        echoed = parse_qs(urlparse(location).query).get("state", [""])[0]
        if existing_state and echoed:
            return None
        return self._create_vulnerability(
            title="OAuth 'state' parameter is not required",
            description=(
                "The authorisation request omitted 'state' and the server still issued a redirect with a code. "
                "Without state the callback cannot distinguish a login started by the user from one an attacker "
                "planted."
            ),
            severity="medium",
            type="oauth_state",
            evidence={
                "authorize": authorize,
                "redirect_uri": redirect_uri,
                "location": location,
                "oracle": "param_optional",
            },
            confidence="firm",
            remediation="Require and verify state, and bind it to the user's session.",
        )

    async def _test_flows(
        self, authorize: str, client_id: str, redirect_uri: str, pkce_present: bool
    ) -> list[Vulnerability]:
        findings: list[Vulnerability] = []
        if not redirect_uri:
            return findings

        parsed = urlparse(authorize)
        query = {key: values[0] for key, values in parse_qs(parsed.query).items()}
        query.update({"client_id": client_id, "redirect_uri": redirect_uri, "response_type": "token", "state": "sntl"})
        token_url = urlunparse(parsed._replace(query=urlencode(query, quote_via=quote)))
        location, _ = await self._authorize(token_url, client_id, redirect_uri, response_type="token")
        if location and ("access_token=" in location or "token_type=" in location):
            findings.append(
                self._create_vulnerability(
                    title="OAuth implicit flow issues tokens in the fragment",
                    description=(
                        "response_type=token was accepted and the redirect carried an access token. Implicit "
                        "flow exposes tokens to browser history and referrer leakage."
                    ),
                    severity="medium",
                    type="oauth_implicit_flow",
                    evidence={"authorize": authorize, "location": location[:300], "oracle": "response_type_accepted"},
                    confidence="firm",
                    remediation="Use authorization code with PKCE for public clients; disable the implicit flow.",
                )
            )

        if pkce_present:
            location, _ = await self._authorize(authorize, client_id, redirect_uri, pkce=False)
            if location and "code=" in location:
                findings.append(
                    self._create_vulnerability(
                        title="PKCE is optional",
                        description=(
                            "The server accepts an authorisation request with no code_challenge, so PKCE can be "
                            "downgraded by an attacker."
                        ),
                        severity="low",
                        type="oauth_pkce_downgrade",
                        evidence={"authorize": authorize, "location": location[:300], "oracle": "param_optional"},
                        confidence="tentative",
                        remediation="Require PKCE for public clients.",
                    )
                )
        return findings

    async def _authorize(
        self,
        authorize: str,
        client_id: str,
        redirect_uri: str,
        *,
        state: str | None = "sntl_state",
        response_type: str = "code",
        pkce: bool = True,
    ) -> tuple[str, int]:
        """Request the authorisation endpoint and return (Location, status)."""
        parsed = urlparse(authorize)
        query = {key: values[0] for key, values in parse_qs(parsed.query).items()}
        query.update({"client_id": client_id, "redirect_uri": redirect_uri, "response_type": response_type})
        if state is not None:
            query["state"] = state
        if pkce:
            query["code_challenge"] = "sntlchallenge"
            query["code_challenge_method"] = "plain"
        target = urlunparse(parsed._replace(query=urlencode(query, quote_via=quote)))

        response: Response = await capture(self.http_client, "GET", target)
        if response.status == 0:
            return "", 0
        location = response.headers.get("location", "")
        return location, response.status


__all__ = ["OAuthScanner"]
