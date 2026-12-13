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
import sqlite3
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path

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


@app.get("/")
async def index():
    return page("<h1>SENTINEL benchmark lab</h1>")
