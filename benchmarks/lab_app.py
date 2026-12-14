"""Deliberately vulnerable lab for measuring SENTINEL's detection rate.

Every flaw has a safe twin with the same parameter and the same page shape:

    /vuln/<case>?<param>=...   the flaw is real (no stubs keyed on scanner payloads)
    /safe/<case>?<param>=...   the same feature written correctly

A finding on /vuln is a true positive, silence there a false negative, and a
finding on /safe a false positive. The app binds to 127.0.0.1 only and is
started by ``scripts/benchmark.py`` for the length of a run. Never expose it.
"""

from __future__ import annotations

import html
import re
import secrets
import sqlite3
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qsl

import jinja2
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse, Response

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

DOCS_DIR = Path(tempfile.mkdtemp(prefix="sentinel-lab-docs-"))
(DOCS_DIR / "welcome.txt").write_text("Welcome to the lab.\n", encoding="utf-8")
(DOCS_DIR / "about.txt").write_text("About the lab.\n", encoding="utf-8")

SAFE_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'",
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}
TRUSTED_ORIGINS = {"https://app.lab.test"}

# Requests in nginx "combined" format, raw (still URL-encoded) like nginx logs
# them. The benchmark feeds these to the Blue Team detectors (purple loop).
ACCESS_LOG: list[str] = []


def page(body: str, status: int = 200) -> HTMLResponse:
    return HTMLResponse(f"<!doctype html><html><head><title>Lab</title></head><body>{body}</body></html>", status)


def _db() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE items (id TEXT PRIMARY KEY, name TEXT)")
    conn.executemany("INSERT INTO items VALUES (?, ?)", [("1", "Laptop"), ("2", "Phone"), ("3", "Tablet")])
    return conn


@app.middleware("http")
async def headers_and_cors(request: Request, call_next):
    response: Response = await call_next(request)
    target = request.url.path + (f"?{request.url.query}" if request.url.query else "")
    stamp = datetime.now(timezone.utc).strftime("%d/%b/%Y:%H:%M:%S +0000")
    agent = request.headers.get("user-agent", "-").replace('"', "'")
    referer = request.headers.get("referer", "-").replace('"', "'")
    client = request.client.host if request.client else "-"
    ACCESS_LOG.append(
        f'{client} - - [{stamp}] "{request.method} {target} HTTP/1.1" {response.status_code} '
        f'{response.headers.get("content-length", "-")} "{referer}" "{agent}"'
    )
    path = request.url.path
    origin = request.headers.get("origin")
    if path.startswith("/safe/"):
        for name, value in SAFE_HEADERS.items():
            response.headers.setdefault(name, value)
        if path == "/safe/cors" and origin in TRUSTED_ORIGINS:
            response.headers["Access-Control-Allow-Origin"] = origin
            response.headers["Access-Control-Allow-Credentials"] = "true"
            response.headers["Vary"] = "Origin"
    elif path == "/vuln/cors" and origin:
        # Reflects any Origin and allows credentials: any site can read the response.
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Access-Control-Allow-Credentials"] = "true"
    return response


# ── Reflected XSS ─────────────────────────────────────────────────────
@app.get("/vuln/xss")
async def xss_vuln(q: str = ""):
    return page(f"<h1>Search</h1><p>Results for {q}</p>")


@app.get("/safe/xss")
async def xss_safe(q: str = ""):
    return page(f"<h1>Search</h1><p>Results for {html.escape(q)}</p>")


# ── SQL injection (SQLite, errors shown) ─────────────────────────────
@app.get("/vuln/sqli")
async def sqli_vuln(id: str = "1"):
    conn = _db()
    try:
        rows = conn.execute(f"SELECT name FROM items WHERE id = '{id}'").fetchall()  # noqa: S608 - the flaw
    except sqlite3.Error as exc:
        return page(f"<h1>Database error</h1><pre>sqlite3.OperationalError: {html.escape(str(exc))}</pre>", 500)
    return page("<h1>Items</h1><ul>" + "".join(f"<li>{html.escape(r[0])}</li>" for r in rows) + "</ul>")


@app.get("/safe/sqli")
async def sqli_safe(id: str = "1"):
    rows = _db().execute("SELECT name FROM items WHERE id = ?", (id,)).fetchall()
    return page("<h1>Items</h1><ul>" + "".join(f"<li>{html.escape(r[0])}</li>" for r in rows) + "</ul>")


# ── OS command injection ──────────────────────────────────────────────
@app.get("/vuln/cmd")
async def cmd_vuln(host: str = "example.com"):
    proc = subprocess.run(  # noqa: S602 - the flaw
        f"echo Checking {host}", shell=True, capture_output=True, text=True, timeout=20
    )
    return page(f"<h1>Status</h1><pre>{html.escape(proc.stdout + proc.stderr)}</pre>")


@app.get("/safe/cmd")
async def cmd_safe(host: str = "example.com"):
    if not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", host):
        return page("<h1>Status</h1><pre>invalid host</pre>", 400)
    proc = subprocess.run(["echo", "Checking", host], capture_output=True, text=True, timeout=5)  # noqa: S603,S607
    return page(f"<h1>Status</h1><pre>{html.escape(proc.stdout)}</pre>")


# ── Path traversal / local file inclusion ─────────────────────────────
@app.get("/vuln/lfi")
async def lfi_vuln(file: str = "welcome.txt"):
    try:
        content = (DOCS_DIR / file).read_text(encoding="utf-8", errors="replace")  # the flaw: no containment
    except OSError:
        return page("<h1>Document</h1><pre>not found</pre>", 404)
    return page(f"<h1>Document</h1><pre>{html.escape(content)}</pre>")


@app.get("/safe/lfi")
async def lfi_safe(file: str = "welcome.txt"):
    if file not in {"welcome.txt", "about.txt"}:
        return page("<h1>Document</h1><pre>not found</pre>", 404)
    return page(f"<h1>Document</h1><pre>{html.escape((DOCS_DIR / file).read_text(encoding='utf-8'))}</pre>")


# ── Open redirect ─────────────────────────────────────────────────────
@app.get("/vuln/redirect")
async def redirect_vuln(next: str = "/"):
    return RedirectResponse(next, status_code=302)


@app.get("/safe/redirect")
async def redirect_safe(next: str = "/"):
    if not next.startswith("/") or next.startswith("//") or "\\" in next:
        next = "/"
    return RedirectResponse(next, status_code=302)


# ── Server-side template injection (Jinja2) ───────────────────────────
_jinja = jinja2.Environment(autoescape=True)


@app.get("/vuln/ssti")
async def ssti_vuln(name: str = "guest"):
    try:
        greeting = _jinja.from_string("Hello " + name).render()  # the flaw: user input is the template
    except Exception as exc:  # noqa: BLE001 - a template error page, like many real apps show
        return page(f"<h1>Error</h1><pre>{html.escape(type(exc).__name__)}: {html.escape(str(exc))}</pre>", 500)
    return page(f"<h1>{greeting}</h1>")


@app.get("/safe/ssti")
async def ssti_safe(name: str = "guest"):
    return page(f"<h1>{_jinja.from_string('Hello {{ name }}').render(name=name)}</h1>")


# ── Security headers and CORS (set by the middleware above) ──────────
@app.get("/vuln/headers")
@app.get("/safe/headers")
async def headers_page():
    return page("<h1>Account</h1><p>Signed in.</p>")


@app.get("/vuln/cors")
@app.get("/safe/cors")
async def cors_api():
    return PlainTextResponse('{"email": "user@lab.test", "api_key": "lab-key"}', media_type="application/json")


# ── Login and per-user objects (authenticated scanning, BOLA) ─────────
# Two accounts, a CSRF-protected login form and invoices owned by one user
# each. /vuln/invoice returns any invoice to any signed-in user; /safe/invoice
# checks ownership.
LAB_USERS = {"alice": "alice-lab-pass", "bob": "bob-lab-pass"}
INVOICES = {"1001": ("alice", "Invoice 1001 for alice: 3 laptops"), "2002": ("bob", "Invoice 2002 for bob: 1 phone")}
_SESSIONS: dict[str, str] = {}
_CSRF_TOKENS: set[str] = set()
SESSION_COOKIE = "lab_session"


def _current_user(request: Request) -> str | None:
    return _SESSIONS.get(request.cookies.get(SESSION_COOKIE, ""))


@app.get("/login")
async def login_form() -> HTMLResponse:
    token = secrets.token_urlsafe(16)
    _CSRF_TOKENS.add(token)
    return page(
        '<form method="post" action="/login">'
        f'<input type="hidden" name="csrf_token" value="{token}">'
        '<input name="username"><input type="password" name="password">'
        '<input type="submit" value="Sign in"></form>'
    )


@app.post("/login")
async def login_submit(request: Request) -> Response:
    form = dict(parse_qsl((await request.body()).decode("utf-8", "replace")))
    if form.get("csrf_token") not in _CSRF_TOKENS:
        return page("<p>Missing or stale CSRF token.</p>", 403)
    _CSRF_TOKENS.discard(form["csrf_token"])
    user = form.get("username", "")
    if LAB_USERS.get(user) != form.get("password"):
        # 200 on failure on purpose: a login check must not trust the status code.
        return page("<p>Invalid credentials.</p>")
    session = secrets.token_urlsafe(24)
    _SESSIONS[session] = user
    response = RedirectResponse("/account", status_code=303)
    response.set_cookie(SESSION_COOKIE, session, httponly=True, samesite="lax")
    return response


@app.get("/account")
async def account(request: Request) -> Response:
    user = _current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    links = "".join(f'<a href="/vuln/invoice?id={i}">{i}</a>' for i, (o, _) in INVOICES.items() if o == user)
    return page(f"<p>Signed in as {html.escape(user)}. <a href='/logout'>Sign out</a></p>{links}")


@app.get("/vuln/invoice")
async def vuln_invoice(request: Request, id: str = "") -> Response:
    if not _current_user(request):
        return page("<p>Sign in first.</p>", 401)
    invoice = INVOICES.get(id)
    return page(f"<p>{html.escape(invoice[1])}</p>") if invoice else page("<p>No such invoice.</p>", 404)


@app.get("/safe/invoice")
async def safe_invoice(request: Request, id: str = "") -> Response:
    user = _current_user(request)
    if not user:
        return page("<p>Sign in first.</p>", 401)
    invoice = INVOICES.get(id)
    if not invoice or invoice[0] != user:
        return page("<p>No such invoice.</p>", 404)
    return page(f"<p>{html.escape(invoice[1])}</p>")


@app.get("/")
async def index():
    return page("<h1>SENTINEL benchmark lab</h1>")
