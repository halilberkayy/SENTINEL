"""Log in through an HTML form before a scan, so modules test the authenticated surface.

    login = FormLogin(
        url="https://app.example.com/login",
        fields={"email": "tester@example.com", "password": os.environ["APP_PASSWORD"]},
        success_text="Sign out",
    )
    cookies = await perform_form_login(http_client, login)

The login page is fetched first so hidden inputs (CSRF tokens, nonces) travel
with the credentials. Session cookies from the response are attached to every
later in-scope request. Success is checked, not assumed: a "wrong password"
page also answers 200, so ``success_text`` is looked for on the page the login
lands on (or ``verify_url``). Without it the login must at least set a cookie.
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin

from .exceptions import ScannerException
from .injection import _parse_forms

logger = logging.getLogger(__name__)


class LoginFailed(ScannerException):
    """The scan was asked to log in and could not."""


@dataclass
class FormLogin:
    url: str
    fields: dict[str, str] = field(default_factory=dict)
    success_text: str | None = None
    verify_url: str | None = None


def parse_login_fields(pairs: tuple[str, ...] | list[str]) -> dict[str, str]:
    """``name=value`` pairs; ``name=env:VAR`` reads the value from the environment.

    Keeps passwords out of shell history and process listings.
    """
    fields: dict[str, str] = {}
    for pair in pairs:
        if "=" not in pair:
            raise ValueError(f"--login-field expects name=value, got '{pair}'")
        name, value = pair.split("=", 1)
        name = name.strip()
        if not name:
            raise ValueError(f"--login-field has an empty name: '{pair}'")
        if value.startswith("env:"):
            variable = value[4:]
            if variable not in os.environ:
                raise ValueError(f"--login-field {name}: environment variable {variable} is not set")
            value = os.environ[variable]
        fields[name] = value
    return fields


def _session_cookies(response: Any) -> dict[str, str]:
    cookies: dict[str, str] = {}
    jar = getattr(response, "cookies", None)
    if jar:
        try:
            for name, morsel in jar.items():
                cookies[str(name)] = str(getattr(morsel, "value", morsel))
        except AttributeError:
            pass
    headers = getattr(response, "headers", None)
    if headers is not None and hasattr(headers, "getall"):
        for header in headers.getall("Set-Cookie", []):
            pair = str(header).split(";", 1)[0]
            if "=" in pair:
                name, value = pair.split("=", 1)
                cookies.setdefault(name.strip(), value.strip())
    return cookies


def _login_form(html: str, url: str, fields: dict[str, str]) -> dict[str, Any] | None:
    """The form that holds the credential fields, or the only form on the page."""
    forms = _parse_forms(html, url)
    wanted = set(fields)
    for form in forms:
        if wanted & set(form["inputs"]):
            return form
    return forms[0] if len(forms) == 1 else None


async def _text(response: Any) -> str:
    try:
        return str(await response.text())
    except Exception:  # noqa: BLE001 - an unreadable body just means no marker
        return ""


async def perform_form_login(client: Any, login: FormLogin) -> dict[str, str]:
    """Submit the login form and attach the session to ``client``. Returns the session cookies."""
    if not login.fields:
        raise LoginFailed("Login needs at least one --login-field.")
    if not client.is_in_scope(login.url):
        raise LoginFailed(f"Login URL {login.url} is outside the scan scope.")

    page = await client.get(login.url)
    if page is None:
        raise LoginFailed(f"Could not load the login page {login.url}.")
    form = _login_form(await _text(page), login.url, login.fields)

    action, method, data = login.url, "POST", dict(login.fields)
    if form is not None:
        # Hidden inputs first so the supplied credentials win on a name clash.
        data = {**form["inputs"], **form.get("submit", {}), **login.fields}
        action = form["action"] or login.url
        method = form["method"] if form["method"] in {"POST", "GET"} else "POST"
    if not client.is_in_scope(action):
        raise LoginFailed(f"The login form posts to {action}, outside the scan scope.")

    cookies = {**_session_cookies(page)}
    if method == "GET":
        response = await client.get(action, params=data, allow_redirects=False)
    else:
        response = await client.post(action, data=data, allow_redirects=False)
    if response is None:
        raise LoginFailed(f"No response from {action}.")
    cookies.update(_session_cookies(response))

    client.set_auth_headers(client.get_auth_headers(), {**client.get_auth_cookies(), **cookies})

    status = int(getattr(response, "status", 0) or 0)
    if login.success_text:
        landing = login.verify_url
        location = response.headers.get("Location") if hasattr(response, "headers") else None
        if not landing and 300 <= status < 400 and location:
            landing = urljoin(action, location)
        landing = landing or action
        if not client.is_in_scope(landing):
            landing = login.url
        if landing == action and 200 <= status < 300:
            body = await _text(response)
        else:
            check = await client.get(landing)
            body = await _text(check) if check is not None else ""
        if login.success_text not in body:
            raise LoginFailed(
                f"Logged-in marker '{login.success_text}' not found on {landing} after login (HTTP {status}). "
                "Check the credentials and field names."
            )
    elif status >= 400:
        raise LoginFailed(f"Login returned HTTP {status}.")
    elif not cookies:
        raise LoginFailed("Login set no cookie and no --login-check marker was given, so success cannot be confirmed.")

    logger.info("Logged in via %s; %d session cookie(s) attached", action, len(cookies))
    return cookies
