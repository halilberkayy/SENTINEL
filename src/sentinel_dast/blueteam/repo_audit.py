"""
Multi-language static repository security auditor for SENTINEL Blue Team Workbench.

Read-only, stdlib-only single-pass scanner covering:
  1. Multi-framework Endpoint & Auth Guard Inventory
     (Next.js App Router/Server Actions/pages-api, Express/Hono/Fastify,
      FastAPI/Flask, Django, Laravel, Spring, Supabase Edge Functions)
  2. Multi-language Static Security Patterns
     (TS/JS, Python, PHP, Go, Java, Kotlin, Ruby, Swift, C#, Vue, Svelte, Astro, Dart)
  3. Git-Tracked Masked Secrets & Tracked .env Detection
  4. Supply Chain Hygiene
     (lockfiles, npm lifecycle install scripts, non-registry deps, unpinned requirements.txt, .npmrc)
  5. GitHub Actions / CI-CD Workflow Security
     (pull_request_target, write-all/missing permissions, unpinned 3rd-party actions, event script injection)
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

PRUNE_DIRS = frozenset(
    {
        ".git",
        "node_modules",
        ".dart_tool",
        "build",
        "Pods",
        ".next",
        ".nuxt",
        ".svelte-kit",
        ".turbo",
        ".venv",
        "venv",
        "__pycache__",
        ".gradle",
        "DerivedData",
        ".build",
        ".pnpm-store",
        ".cache",
        ".expo",
        "target",
        "dist",
        "out",
        ".output",
        "coverage",
        ".idea",
        "vendor",
        ".brain",
        ".claude",
        ".agents",
    }
)

SRC_EXTS = frozenset("ts tsx js jsx mjs cjs py go rs java kt swift cs php rb vue svelte astro dart".split())
TEXT_EXTS = SRC_EXTS | frozenset("json yaml yml toml env ini cfg conf xml plist properties sh md txt gradle".split())
TEST_PATH_RE = re.compile(r"(^|/)\w*(tests?|specs?|__mocks__|fixtures?)/|[._](test|spec)\.\w+$", re.I)

AUTH_GUARD_RE = re.compile(
    r"\b(getServerSession|getSession|getUser|currentUser|requireAuth\w*|require(?:User|Session|Admin|Operator|Role)\w*"
    r"|isAuthenticated|authorize\w*|withAuth\w*|verify(?:Token|Session|Jwt|Signature|Webhook)\w*|validateToken"
    r"|auth\(\)|clerkClient|supabase\.auth|login_required|permission_classes|IsAuthenticated|Depends\(\s*\w*(?:user|auth)\w*"
    r"|PreAuthorize|Secured|->middleware\(|ensureAuth\w*|checkAuth\w*|assert(?:User|Owner|Admin)\w*)",
    re.I,
)

JS_ROUTER_RE = re.compile(
    r"\b(\w*(?:app|router|routes?|api|server))\.(get|post|put|patch|delete|all)\(\s*([\"'`][^\"'`]*[\"'`])", re.I
)
PY_ROUTE_RE = re.compile(r"@(\w+)\.(get|post|put|patch|delete|route|api_route)\(\s*([\"'][^\"']*[\"'])")
LARAVEL_ROUTE_RE = re.compile(r"Route::(get|post|put|patch|delete|any|resource|apiResource)\(\s*([\"'][^\"']*[\"'])")
SPRING_ROUTE_RE = re.compile(
    r"@(Get|Post|Put|Patch|Delete|Request)Mapping(?:\(\s*(?:value\s*=\s*)?([\"'][^\"']*[\"']))?"
)
DJANGO_ROUTE_RE = re.compile(r"\b(?:re_)?path\(\s*r?([\"'][^\"']*[\"'])")

STATIC_PATTERNS: list[tuple[str, str, str, re.Pattern[str], str]] = [
    (
        "SQL string concatenation",
        "high",
        "CWE-89",
        re.compile(
            r"(?:query|execute|raw|prepare|queryRawUnsafe|executeRawUnsafe|exec)\w*\(\s*(?:f[\"']|[`\"'][^`\"']*(?:\$\{|\"\s*\+|'\s*\+|%s|\{\w*\}))"
            r"|[`\"'][^`\"']*\b(?:SELECT\b.+\bFROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b[^`\"']*(?:\$\{|\"\s*\+|'\s*\+)",
            re.I,
        ),
        "Use parameterized queries / prepared statements instead of string interpolation.",
    ),
    (
        "Code or raw HTML sink",
        "high",
        "CWE-79",
        re.compile(
            r"\beval\(|new Function\(|dangerouslySetInnerHTML|\.innerHTML\s*=|\bv-html=|document\.write\(|\{@html\b|pickle\.loads\(|yaml\.load\((?![^)]*Safe)"
        ),
        "Avoid unsafe dynamic code execution or raw HTML sinks; sanitize with a strict allowlist or safe loader.",
    ),
    (
        "Shell command invocation",
        "high",
        "CWE-78",
        re.compile(
            r"child_process|\bexecSync\(|\bexec\(\s*[`\"'][^`\"']*\$\{|shell\s*=\s*True|os\.system\(|Runtime\.getRuntime\(\)\.exec"
        ),
        "Pass commands as argument arrays with shell=False and strictly validate any user-influenced arguments.",
    ),
    (
        "Weak randomness for security token",
        "medium",
        "CWE-330",
        re.compile(
            r"Math\.random\(\).*(token|secret|key|otp|code|password|session|nonce)|(token|secret|key|otp|code|password|session|nonce).*Math\.random\(\)"
            r"|random\.(?:random|randint|choice)\(.*(token|secret|otp|password)",
            re.I,
        ),
        "Use a CSPRNG (crypto.randomBytes / secrets.token_urlsafe) for tokens, OTPs, and session IDs.",
    ),
    (
        "Wildcard CORS configuration",
        "medium",
        "CWE-942",
        re.compile(
            r"Access-Control-Allow-Origin[\"']?\s*[:,]\s*[\"']\*|origin\s*:\s*(?:[\"']\*[\"']|true)|allow_origins\s*=\s*\[\s*[\"']\*|\bcors\(\s*\)"
        ),
        "Restrict CORS to an explicit allowlist of trusted origins.",
    ),
    (
        "Relaxed cookie flags",
        "medium",
        "CWE-614",
        re.compile(r"httpOnly\s*:\s*false|secure\s*:\s*false|sameSite\s*:\s*[\"']none", re.I),
        "Set HttpOnly, Secure, and SameSite=Lax/Strict on session and authentication cookies.",
    ),
    (
        "TLS verification disabled",
        "high",
        "CWE-295",
        re.compile(
            r"rejectUnauthorized\s*:\s*false|verify\s*=\s*False|NODE_TLS_REJECT_UNAUTHORIZED|InsecureSkipVerify\s*:\s*true"
        ),
        "Enable TLS certificate verification in all production HTTP/TLS clients.",
    ),
    (
        "Request-driven server fetch (SSRF candidate)",
        "high",
        "CWE-918",
        re.compile(
            r"\b(?:fetch|axios(?:\.\w+)?|got|requests\.(?:get|post)|httpx\.(?:get|post)|urlopen)\(\s*(?:req|request|body|params|query|input|searchParams)\b[\w.\[\]\"']*"
        ),
        "Validate outbound URLs against an allowlist of hosts/schemes and block private/metadata IP ranges.",
    ),
    (
        "Unverified JWT decode / alg=none",
        "critical",
        "CWE-347",
        re.compile(
            r"\bjwt\.decode\(|decodeJwt\(|algorithms?\s*[:=]\s*\[?\s*[\"']none|verify_signature[\"']?\s*:\s*False", re.I
        ),
        "Always verify JWT signatures using pinned asymmetric or strong HMAC algorithms.",
    ),
    (
        "Sensitive token stored in browser WebStorage",
        "medium",
        "CWE-922",
        re.compile(r"(?:localStorage|sessionStorage)\.setItem\([^)]*(token|jwt|session|secret)", re.I),
        "Store session tokens in HttpOnly, Secure cookies rather than localStorage/sessionStorage.",
    ),
    (
        "Debug mode enabled",
        "medium",
        "CWE-489",
        re.compile(r"^\s*DEBUG\s*=\s*True|app\.run\([^)]*debug\s*=\s*True|\bdisplay_errors\s*=\s*On", re.I),
        "Disable debug mode and verbose error traces in production deployments.",
    ),
]

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("AWS Access Key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Stripe Live Key", re.compile(r"\b[sr]k_live_[0-9a-zA-Z]{16,}")),
    ("GitHub Token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})")),
    ("Google API Key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("Slack Token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}")),
    ("Anthropic / OpenAI Key", re.compile(r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_\-]{32,}")),
    ("Private Key Material", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY")),
    (
        "Hardcoded Secret Assignment",
        re.compile(
            r"(?i)\b(?:api[_-]?key|secret|token|passwd|password|private[_-]?key)\w*[\"']?\s*[:=]\s*[\"']([A-Za-z0-9_\-/+=.]{20,})[\"']"
        ),
    ),
]

PLACEHOLDER_RE = re.compile(
    r"(?i)x{4,}|your[-_ ]|example|changeme|placeholder|dummy|sample|test[-_]?key|synthetic|<[^>]+>|\*{4,}|0{8,}|process\.env|os\.environ"
)

LOCKFILE_NAMES = (
    "pnpm-lock.yaml",
    "package-lock.json",
    "yarn.lock",
    "bun.lock",
    "bun.lockb",
    "uv.lock",
    "poetry.lock",
    "Cargo.lock",
    "composer.lock",
    "pubspec.lock",
    "go.sum",
    "Gemfile.lock",
)


def _walk_repo(repo: Path) -> list[tuple[str, Path]]:
    out: list[tuple[str, Path]] = []
    for dp, dns, fns in os.walk(repo):
        dns[:] = [d for d in dns if d not in PRUNE_DIRS]
        for fn in fns:
            p = Path(dp, fn)
            out.append((p.relative_to(repo).as_posix(), p))
    out.sort(key=lambda item: item[0])
    return out


def _read_text(path: Path, cap: int = 1_500_000) -> str:
    try:
        if path.stat().st_size > cap:
            return ""
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _mask_secret(value: str) -> str:
    return f"{value[:4]}…({len(value)} chars)"


def _auth_guards_in(text: str) -> str | None:
    names = sorted({m.group(0).rstrip("(").strip() for m in AUTH_GUARD_RE.finditer(text)})
    return ", ".join(names[:3]) if names else None


def _scan_endpoints(files: list[tuple[str, Path]]) -> dict[str, Any]:
    endpoints: list[dict[str, Any]] = []
    global_guards: list[dict[str, Any]] = []
    has_middleware_file = False

    for rel, p in files:
        name = rel.rsplit("/", 1)[-1]
        ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
        if name in {"middleware.ts", "middleware.js", "proxy.ts"}:
            has_middleware_file = True
        if ext not in SRC_EXTS or TEST_PATH_RE.search(rel):
            continue
        text = _read_text(p)
        if not text:
            continue

        file_guard = _auth_guards_in(text)

        if re.fullmatch(r"route\.(ts|tsx|js|mjs)", name) and re.search(r"(^|/)app/", rel):
            verbs = sorted(
                set(
                    re.findall(
                        r"export\s+(?:async\s+)?(?:function|const)\s+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b", text
                    )
                )
            )
            endpoints.append(
                {
                    "location": rel,
                    "endpoint": " ".join(verbs) or "route",
                    "auth_guard": file_guard,
                    "framework": "nextjs",
                }
            )
        elif re.search(r"(^|/)pages/api/", rel):
            endpoints.append(
                {"location": rel, "endpoint": "pages/api", "auth_guard": file_guard, "framework": "nextjs"}
            )
        elif re.search(r"(^|/)supabase/functions/[^/]+/index\.ts$", rel):
            endpoints.append(
                {"location": rel, "endpoint": "edge function", "auth_guard": file_guard, "framework": "supabase"}
            )

        if re.search(r"\A(?:\s|//[^\n]*\n|/\*.*?\*/)*[\"']use server[\"']", text, re.S):
            for fn_a, fn_b in re.findall(
                r"export\s+(?:async\s+)?function\s+(\w+)|export\s+const\s+(\w+)\s*=\s*async", text
            ):
                endpoints.append(
                    {
                        "location": rel,
                        "endpoint": f"server action {fn_a or fn_b}",
                        "auth_guard": file_guard,
                        "framework": "nextjs",
                    }
                )

        for idx, line in enumerate(text.split("\n"), start=1):
            if ext in {"ts", "tsx", "js", "jsx", "mjs", "cjs"}:
                if re.search(r"\.use\(", line) and AUTH_GUARD_RE.search(line):
                    global_guards.append({"location": f"{rel}:{idx}", "snippet": " ".join(line.split())[:100]})
                m = JS_ROUTER_RE.search(line)
                if m:
                    endpoints.append(
                        {
                            "location": f"{rel}:{idx}",
                            "endpoint": f"{m.group(2).upper()} {m.group(3)}",
                            "auth_guard": _auth_guards_in(line),
                            "framework": "js-router",
                        }
                    )
                    continue
            if ext == "py":
                m = PY_ROUTE_RE.search(line)
                if m:
                    endpoints.append(
                        {
                            "location": f"{rel}:{idx}",
                            "endpoint": f"{m.group(2).upper()} {m.group(3)}",
                            "auth_guard": file_guard,
                            "framework": "python-web",
                        }
                    )
                    continue
            if ext == "php":
                m = LARAVEL_ROUTE_RE.search(line)
                if m:
                    endpoints.append(
                        {
                            "location": f"{rel}:{idx}",
                            "endpoint": f"{m.group(1).upper()} {m.group(2)}",
                            "auth_guard": _auth_guards_in(line) or file_guard,
                            "framework": "laravel",
                        }
                    )
                    continue
            if ext in {"java", "kt"}:
                m = SPRING_ROUTE_RE.search(line)
                if m:
                    endpoints.append(
                        {
                            "location": f"{rel}:{idx}",
                            "endpoint": f"{m.group(1).upper()} {m.group(2) or ''}".strip(),
                            "auth_guard": file_guard,
                            "framework": "spring",
                        }
                    )
                    continue
            if name == "urls.py":
                m = DJANGO_ROUTE_RE.search(line)
                if m:
                    endpoints.append(
                        {
                            "location": f"{rel}:{idx}",
                            "endpoint": f"path {m.group(1)}",
                            "auth_guard": file_guard,
                            "framework": "django",
                        }
                    )

    unguarded = [ep for ep in endpoints if not ep["auth_guard"]]
    guarded = [ep for ep in endpoints if ep["auth_guard"]]
    return {
        "total": len(endpoints),
        "unguarded_count": len(unguarded),
        "guarded_count": len(guarded),
        "has_middleware_file": has_middleware_file,
        "global_guards": global_guards,
        "unguarded": unguarded,
        "guarded": guarded,
    }


def _scan_static_patterns(files: list[tuple[str, Path]]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for rel, p in files:
        ext = rel.rsplit(".", 1)[-1].lower() if "." in rel else ""
        if ext not in SRC_EXTS or TEST_PATH_RE.search(rel):
            continue
        text = _read_text(p)
        if not text:
            continue
        for idx, line in enumerate(text.split("\n"), start=1):
            if len(line) > 600:
                continue
            for label, severity, cwe, rx, remediation in STATIC_PATTERNS:
                if rx.search(line):
                    findings.append(
                        {
                            "category": "static_pattern",
                            "title": label,
                            "severity": severity,
                            "cwe_id": cwe,
                            "location": f"{rel}:{idx}",
                            "snippet": " ".join(line.split())[:110],
                            "remediation": remediation,
                        }
                    )
    return findings


def _scan_secrets(repo: Path, files: list[tuple[str, Path]]) -> dict[str, Any]:
    tracked: set[str] | None = None
    git_bin = shutil.which("git")
    if git_bin:
        try:
            ls = subprocess.run(  # noqa: S603
                [git_bin, "-C", str(repo), "ls-files"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            if ls.returncode == 0:
                tracked = set(ls.stdout.splitlines())
        except Exception:
            tracked = None

    masked_hits: list[dict[str, Any]] = []
    tracked_envs: list[str] = []

    for rel, p in files:
        name = rel.rsplit("/", 1)[-1]
        if tracked is not None and rel not in tracked:
            continue
        if re.fullmatch(r"\.env(\.(?!example|sample|template|dist)[\w.-]+)?", name):
            tracked_envs.append(rel)
        ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
        if ext not in TEXT_EXTS or re.search(r"lock(\.json|\.yaml|file)?$|\.lock$", name) or TEST_PATH_RE.search(rel):
            continue
        text = _read_text(p, cap=400_000)
        if not text:
            continue
        for idx, line in enumerate(text.split("\n"), start=1):
            if len(line) > 600:
                continue
            for label, rx in SECRET_PATTERNS:
                m = rx.search(line)
                if not m:
                    continue
                val = m.group(m.lastindex or 0)
                if label == "Hardcoded Secret Assignment":
                    has_mix = bool(re.search(r"\d", val) and re.search(r"[A-Za-z]", val))
                    strong_case = len(val) >= 32 or (bool(re.search(r"[a-z]", val)) and bool(re.search(r"[A-Z]", val)))
                    if not (has_mix and strong_case):
                        continue
                if PLACEHOLDER_RE.search(line):
                    continue
                masked_hits.append(
                    {
                        "category": "secret",
                        "title": label,
                        "severity": "critical",
                        "cwe_id": "CWE-798",
                        "location": f"{rel}:{idx}",
                        "masked_value": _mask_secret(val),
                        "remediation": "Rotate the exposed credential immediately and move it to a secrets manager or untracked environment variable.",
                    }
                )
                break

    return {
        "git_tracked_only": tracked is not None,
        "tracked_env_files": tracked_envs,
        "masked_candidates": masked_hits,
    }


def _scan_supply_chain(repo: Path, files: list[tuple[str, Path]]) -> dict[str, Any]:
    names = {rel for rel, _ in files}
    locks = [lf for lf in LOCKFILE_NAMES if lf in names]
    install_scripts: list[dict[str, str]] = []
    odd_dependencies: list[dict[str, str]] = []
    notes: list[dict[str, str]] = []

    for rel, p in files:
        base = rel.rsplit("/", 1)[-1]
        if base == "package.json" and rel.count("/") <= 3:
            try:
                data = json.loads(_read_text(p) or "{}")
            except ValueError:
                continue
            scripts = data.get("scripts") or {}
            for hook in ("preinstall", "install", "postinstall", "prepare"):
                if hook in scripts:
                    install_scripts.append({"file": rel, "hook": hook, "command": str(scripts[hook])[:90]})
            for group in ("dependencies", "devDependencies", "optionalDependencies"):
                for dep, ver in (data.get(group) or {}).items():
                    ver_s = str(ver)
                    if re.match(r"(git\+|git:|https?:|github:|file:|link:)", ver_s) or ver_s in {"*", "latest", ""}:
                        odd_dependencies.append({"file": rel, "dependency": dep, "spec": ver_s})
        elif base == "requirements.txt":
            loose = [
                ln
                for ln in _read_text(p).split("\n")
                if ln.strip() and not ln.lstrip().startswith(("#", "-")) and "==" not in ln
            ]
            if loose:
                notes.append(
                    {
                        "severity": "medium",
                        "location": rel,
                        "message": f"{len(loose)} unpinned dependency line(s) without '==' in {rel}.",
                    }
                )

    if "package.json" in names and not any(
        lf in locks for lf in ("pnpm-lock.yaml", "package-lock.json", "yarn.lock", "bun.lock", "bun.lockb")
    ):
        notes.append(
            {
                "severity": "high",
                "location": "package.json",
                "message": "package.json found without a JS lockfile (installs are non-reproducible).",
            }
        )

    npmrc = _read_text(repo / ".npmrc")
    if "package.json" in names and "ignore-scripts=true" not in npmrc.replace(" ", ""):
        notes.append(
            {
                "severity": "low",
                "location": ".npmrc",
                "message": "Lifecycle install scripts are not globally disabled (.npmrc missing ignore-scripts=true).",
            }
        )

    return {
        "lockfiles": locks,
        "install_scripts": install_scripts,
        "odd_dependencies": odd_dependencies,
        "notes": notes,
    }


def _scan_ci_workflows(files: list[tuple[str, Path]]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for rel, p in files:
        if not re.match(r"\.github/workflows/[^/]+\.ya?ml$", rel):
            continue
        text = _read_text(p)
        if not text:
            continue
        if "pull_request_target" in text:
            findings.append(
                {
                    "category": "ci_cd",
                    "title": "pull_request_target workflow trigger",
                    "severity": "high",
                    "cwe_id": "CWE-829",
                    "location": rel,
                    "detail": "Fork PR code can execute with repository secrets if checked out under pull_request_target.",
                    "remediation": "Prefer pull_request or avoid checking out untrusted PR head code in pull_request_target workflows.",
                }
            )
        if re.search(r"permissions:\s*write-all", text):
            findings.append(
                {
                    "category": "ci_cd",
                    "title": "Overly broad CI token permissions (write-all)",
                    "severity": "high",
                    "cwe_id": "CWE-269",
                    "location": rel,
                    "detail": "Workflow grants write-all GITHUB_TOKEN permissions.",
                    "remediation": "Set top-level `permissions: { contents: read }` and grant write only to jobs that need it.",
                }
            )
        elif not re.search(r"^permissions:", text, re.M):
            findings.append(
                {
                    "category": "ci_cd",
                    "title": "Missing top-level permissions block in workflow",
                    "severity": "medium",
                    "cwe_id": "CWE-269",
                    "location": rel,
                    "detail": "Workflow omits top-level `permissions:` and inherits repository default token scope.",
                    "remediation": "Declare explicit least-privilege top-level `permissions: { contents: read }`.",
                }
            )
        for idx, line in enumerate(text.split("\n"), start=1):
            m = re.search(r"uses:\s*([\w.-]+/[\w./-]+)@([\w.-]+)", line)
            if (
                m
                and not re.fullmatch(r"[0-9a-f]{40}", m.group(2))
                and not m.group(1).startswith(("actions/", "github/"))
            ):
                findings.append(
                    {
                        "category": "ci_cd",
                        "title": "Third-party GitHub Action not pinned to commit SHA",
                        "severity": "medium",
                        "cwe_id": "CWE-829",
                        "location": f"{rel}:{idx}",
                        "detail": f"{m.group(1)}@{m.group(2)} uses a mutable tag/branch instead of a 40-char commit SHA.",
                        "remediation": "Pin third-party actions to a full 40-character commit SHA.",
                    }
                )
            if re.search(r"\$\{\{\s*github\.(event\.(issue|pull_request|comment|review)\.(title|body)|head_ref)", line):
                findings.append(
                    {
                        "category": "ci_cd",
                        "title": "Untrusted GitHub event expression interpolation",
                        "severity": "high",
                        "cwe_id": "CWE-78",
                        "location": f"{rel}:{idx}",
                        "detail": "Direct interpolation of untrusted PR/issue/branch metadata can cause shell command injection in run: steps.",
                        "remediation": "Pass untrusted event values via environment variables (`env:`) and quote them in shell scripts.",
                    }
                )
    return findings


def audit_repository(repo_path: str | Path, *, max_items_per_group: int = 100) -> dict[str, Any]:
    """Run a single-pass read-only security audit on a local repository."""
    repo = Path(repo_path).expanduser().resolve()
    if not repo.exists() or not repo.is_dir():
        raise ValueError(f"Repository path does not exist or is not a directory: {repo_path}")

    files = _walk_repo(repo)
    ep_data = _scan_endpoints(files)
    static_findings = _scan_static_patterns(files)
    secret_data = _scan_secrets(repo, files)
    sc_data = _scan_supply_chain(repo, files)
    ci_findings = _scan_ci_workflows(files)

    # Consolidate normalized findings for unified severity scoring & offline reports
    normalized_findings: list[dict[str, Any]] = []

    for env_file in secret_data["tracked_env_files"]:
        normalized_findings.append(
            {
                "title": f"Git-tracked environment file: {env_file}",
                "severity": "critical",
                "type": "tracked_env_file",
                "module": "repo_audit.secrets",
                "cwe_id": "CWE-312",
                "description": f"Environment file '{env_file}' is tracked by Git and may expose live secrets.",
                "remediation": "Remove from Git history/index, add to .gitignore, and rotate contained credentials.",
            }
        )

    for sec in secret_data["masked_candidates"]:
        normalized_findings.append(
            {
                "title": f"{sec['title']} candidate at {sec['location']}",
                "severity": sec["severity"],
                "type": "hardcoded_secret",
                "module": "repo_audit.secrets",
                "cwe_id": sec["cwe_id"],
                "description": f"Masked value: {sec['masked_value']} (verify whether live secret).",
                "remediation": sec["remediation"],
            }
        )

    for ci in ci_findings:
        normalized_findings.append(
            {
                "title": f"{ci['title']} ({ci['location']})",
                "severity": ci["severity"],
                "type": "ci_cd_risk",
                "module": "repo_audit.ci_cd",
                "cwe_id": ci["cwe_id"],
                "description": ci["detail"],
                "remediation": ci["remediation"],
            }
        )

    for sc_note in sc_data["notes"]:
        normalized_findings.append(
            {
                "title": f"Supply Chain: {sc_note['location']}",
                "severity": sc_note["severity"],
                "type": "supply_chain_hygiene",
                "module": "repo_audit.supply_chain",
                "cwe_id": "CWE-829",
                "description": sc_note["message"],
                "remediation": "Pin dependencies in a lockfile and disable automatic lifecycle install scripts where possible.",
            }
        )

    for script in sc_data["install_scripts"]:
        normalized_findings.append(
            {
                "title": f"Package install hook '{script['hook']}' in {script['file']}",
                "severity": "medium",
                "type": "install_script_hook",
                "module": "repo_audit.supply_chain",
                "cwe_id": "CWE-829",
                "description": f"Lifecycle script executes during install: {script['command']}",
                "remediation": "Audit install hooks carefully and consider setting ignore-scripts=true in .npmrc.",
            }
        )

    for dep in sc_data["odd_dependencies"]:
        normalized_findings.append(
            {
                "title": f"Non-registry or unpinned dependency '{dep['dependency']}' in {dep['file']}",
                "severity": "medium",
                "type": "unpinned_dependency",
                "module": "repo_audit.supply_chain",
                "cwe_id": "CWE-829",
                "description": f"Dependency version specifier '{dep['spec']}' bypasses pinned registry resolution.",
                "remediation": "Pin the dependency to an exact registry version verified by a lockfile.",
            }
        )

    for sf in static_findings:
        normalized_findings.append(
            {
                "title": f"{sf['title']} at {sf['location']}",
                "severity": sf["severity"],
                "type": "static_pattern",
                "module": "repo_audit.sast",
                "cwe_id": sf["cwe_id"],
                "description": f"Candidate pattern: {sf['snippet']}",
                "remediation": sf["remediation"],
            }
        )

    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in normalized_findings:
        sev = str(f.get("severity", "info")).lower()
        counts[sev] = counts.get(sev, 0) + 1

    penalty = counts["critical"] * 20 + counts["high"] * 10 + counts["medium"] * 4 + counts["low"] * 1
    score = max(0, 100 - penalty)

    return {
        "repo_path": str(repo),
        "audited_at": datetime.now(UTC).isoformat(),
        "files_scanned": len(files),
        "score": score,
        "severity_counts": counts,
        "total_findings": len(normalized_findings),
        "endpoints": {
            **ep_data,
            "unguarded": ep_data["unguarded"][:max_items_per_group],
            "guarded": ep_data["guarded"][:max_items_per_group],
        },
        "static_findings": static_findings[:max_items_per_group],
        "secrets": {
            "git_tracked_only": secret_data["git_tracked_only"],
            "tracked_env_files": secret_data["tracked_env_files"],
            "masked_candidates": secret_data["masked_candidates"][:max_items_per_group],
        },
        "supply_chain": sc_data,
        "ci_cd": ci_findings[:max_items_per_group],
        "findings": normalized_findings[: max_items_per_group * 2],
    }


def repo_audit_to_scan_dict(audit: dict[str, Any]) -> dict[str, Any]:
    """Convert an audit_repository() result into the standard scan structure for offline PDF/MD/TXT export."""
    return {
        "scan_id": f"repo-audit-{Path(audit['repo_path']).name}",
        "url": f"repo://{audit['repo_path']}",
        "completed_at": audit["audited_at"],
        "results": [
            {
                "module": "blueteam.repo_audit",
                "status": "completed",
                "vulnerabilities": audit.get("findings", []),
            }
        ],
        "not_tested": [
            "Runtime authentication, multi-role IDOR/BOLA, and tenant isolation (requires running app + test accounts).",
            "Payment, coupon, refund, concurrency/race-condition, and business-logic flows.",
            "Live TLS cipher negotiation, WAF/SIEM alerting pipelines, and cloud IAM runtime permissions.",
            "Static candidates require manual or dynamic verification before treating as confirmed exploitable flaws.",
        ],
    }
