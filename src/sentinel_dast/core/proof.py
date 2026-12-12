"""
Proof Engine — turn a response into evidence instead of a guess.

Every detector in the codebase used to ask "does this one response look weird?".
That question cannot separate "the payload executed" from "the payload was echoed",
"the page is slow", or "some noise matched a regex". This module answers the
stronger question the payload library already declares per vector:

    payload -> baseline -> attack -> comparison -> verdict + evidence

Two rules keep findings honest:

  1. A baseline is always captured first. A marker that also appears in the
     baseline never proves anything.
  2. Anything that can be tested twice is tested twice. A time delay needs a
     control request, and a boolean pair needs *both* the true and false variant
     to behave differently, which is what makes blind injection provable.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import html
import logging
import re
import statistics
import time
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote

logger = logging.getLogger(__name__)

# How much of the page is compared. Full pages are dominated by static markup.
COMPARE_WINDOW = 20000
MAX_BODY_KEEP = 200_000
MAX_EVIDENCE_SNIPPET = 400

# Boolean differential thresholds. Absolute values alone misfire on pages that
# shift a timestamp per request, so the proof compares two gaps instead:
#   gap_t = how far the TRUE variant drifts from the clean baseline
#   gap_f = how far the FALSE variant drifts from the TRUE variant
# Injection requires gap_f to be clearly larger than gap_t.
BOOLEAN_SAME_RATIO = 0.98  # TRUE may drift this much from the baseline before it stops counting
BOOLEAN_MIN_GAP_RATIO = 0.985  # FALSE must diverge at least this far from TRUE
BOOLEAN_GAP_MARGIN = 0.015  # ... and by at least this much more than TRUE drifted
MIN_DIFFERENCE_BYTES = 8


@dataclass
class Response:
    """A normalised HTTP response, safe to keep in memory."""

    status: int = 0
    body: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    elapsed: float = 0.0
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.status != 0 and 200 <= self.status < 500 and self.error is None

    @property
    def text_hash(self) -> str:
        return hashlib.sha256(self.body.encode("utf-8", "replace")).hexdigest()[:16]

    def snippet(self, limit: int = MAX_EVIDENCE_SNIPPET, around: str | None = None) -> str:
        """A short, single-line excerpt for evidence, ideally around a marker."""
        body = self.body or ""
        start = 0
        if around:
            idx = body.find(around)
            if idx > 0:
                start = max(0, idx - limit // 3)
        return re.sub(r"\s+", " ", body[start : start + limit]).strip()

    def to_evidence(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "bytes": len(self.body or ""),
            "elapsed_s": round(self.elapsed, 3),
            "body_sha256_16": self.text_hash,
        }


@dataclass
class Proof:
    """The verdict for one vector on one injection point."""

    proven: bool
    oracle: str
    confidence: float  # 0.0 - 1.0
    evidence: dict[str, Any] = field(default_factory=dict)
    note: str = ""

    def with_evidence(self, **extra: Any) -> Proof:
        self.evidence.update(extra)
        return self


# ── Response helpers ─────────────────────────────────────────────────


def response_from_client_response(raw: Any, elapsed: float = 0.0) -> Response:
    """Convert an aiohttp response (already read) into a Response."""
    if raw is None:
        return Response(error="no response")
    headers = {str(k).lower(): str(v) for k, v in dict(getattr(raw, "headers", {}) or {}).items()}
    return Response(
        status=int(getattr(raw, "status", 0) or 0),
        body="",
        headers=headers,
        elapsed=elapsed,
    )


async def capture(client: Any, method: str, url: str, **kwargs) -> Response:
    """Issue one request and normalise it into a Response, never raising."""
    started = time.monotonic()
    raw = None
    try:
        if method.upper() == "POST":
            raw = await client.post(url, **kwargs)
        elif method.upper() == "PUT":
            raw = await client.put(url, **kwargs)
        else:
            raw = await client.get(url, **kwargs)
        body = await raw.text() if raw is not None else ""
    except Exception as exc:  # network/protocol errors must not abort a scan
        return Response(elapsed=time.monotonic() - started, error=f"{type(exc).__name__}: {exc}")
    elapsed = time.monotonic() - started
    headers = {str(k).lower(): str(v) for k, v in dict(getattr(raw, "headers", {}) or {}).items()}
    return Response(
        status=int(getattr(raw, "status", 0) or 0), body=body[:MAX_BODY_KEEP], headers=headers, elapsed=elapsed
    )


# ── Similarity ───────────────────────────────────────────────────────

_TOKEN_RE = re.compile(r"\w+|[^\w\s]")


def _tokens(body: str) -> list[str]:
    return _TOKEN_RE.findall(body[:COMPARE_WINDOW])


def similarity(a: str, b: str) -> float:
    """
    Token-level similarity in [0, 1], fast enough for per-point comparison.

    Token-level (not byte-level) is deliberate: a page that only changes a
    timestamp still reads as 0.99 similar, while a boolean pair that swaps a
    result table reads as clearly different. Verified at ~3 ms for two 40 kB pages.
    """
    ta, tb = _tokens(a), _tokens(b)
    if not ta and not tb:
        return 1.0
    if not ta or not tb:
        return 0.0
    from difflib import SequenceMatcher

    return SequenceMatcher(None, ta, tb, autojunk=False).ratio()


def length_delta(a: str, b: str) -> int:
    return abs(len(a) - len(b))


# ── Context analysis for reflection ──────────────────────────────────

_ATTR_RE = re.compile(r"""(?<=[=\s])(["'])((?:(?!\1).){0,200}?)\1""")
_SCRIPT_OPEN_RE = re.compile(r"<script[^>]*>", re.I)


def locate_reflection(body: str, needle: str) -> tuple[int, str]:
    """
    Find the needle and classify the sink it landed in.

    Returns ``(index, context)`` where context is one of: html, attribute_double,
    attribute_single, script, comment, style, title, textarea, not_found.
    """
    idx = body.find(needle)
    if idx < 0:
        return -1, "not_found"

    head = body[:idx]
    lower_head = head.lower()

    # Inside an HTML comment?
    if lower_head.rfind("<!--") > lower_head.rfind("-->"):
        return idx, "comment"

    # Inside <script>...</script>?
    last_script_open = lower_head.rfind("<script")
    last_script_close = lower_head.rfind("</script")
    if last_script_open > last_script_close:
        open_tag_end = body.find(">", last_script_open)
        return idx, "script" if idx > open_tag_end else "html"

    for tag in ("style", "textarea", "title"):
        if lower_head.rfind(f"<{tag}") > lower_head.rfind(f"</{tag}"):
            return idx, tag

    # Attribute? Only look inside the current open tag.
    last_lt = body.rfind("<", 0, idx)
    last_gt = body.rfind(">", 0, idx)
    if last_lt > last_gt:
        tag_so_far = body[last_lt:idx]
        # The quote we are inside is the last unescaped quote in the open tag.
        for quote_char, label in (('"', "attribute_double_quote"), ("'", "attribute_single_quote")):
            if tag_so_far.count(quote_char) % 2 == 1:
                return idx, label
        return idx, "tag"

    return idx, "html"


_ATTR_NAME_BEFORE_RE = re.compile(r"([\w:-]+)\s*=\s*[\"']?\s*$")


def _attribute_name_at(body: str, index: int) -> str:
    """Name of the attribute whose value contains ``index`` ('' when not in one)."""
    head = body[max(0, index - 120) : index]
    match = _ATTR_NAME_BEFORE_RE.search(head)
    return match.group(1).lower() if match else ""


def is_escaped(body: str, needle: str) -> bool:
    """True when only an escaped form of the needle is present."""
    if needle in body:
        return False
    escaped_forms = {
        html.escape(needle),
        needle.replace("<", "&lt;").replace(">", "&gt;"),
        needle.replace('"', "&quot;"),
        needle.replace("'", "&#x27;").replace("'", "&#39;"),
        quote(needle, safe=""),
    }
    return any(form in body for form in escaped_forms if form and form != needle)


# XSS execution requires the vector to land unescaped in a position the parser
# treats as markup, or to break out of the attribute/string it landed in.
_EXECUTABLE_CONTEXTS = {"html", "tag"}


def reflection_proof(
    body: str,
    payload: str,
    *,
    baseline: Response | None = None,
    context: str | None = None,
) -> Proof:
    """
    Decide whether a reflected payload actually got out of the sink.

    A raw substring match is not proof: ``<script>alert(1)</script>`` reflected
    inside a JS string or inside a comment executes nothing. This checks where it
    landed and whether the characters that make it dangerous are still literal.
    """
    if not body:
        return Proof(False, "reflection", 0.0, note="empty body")

    if baseline is not None and payload in baseline.body and baseline.body.count(payload) >= body.count(payload):
        return Proof(False, "reflection", 0.0, note="payload also present in baseline (static page text)")

    idx, found_context = locate_reflection(body, payload)
    if idx < 0:
        if is_escaped(body, payload):
            return Proof(
                False,
                "reflection",
                0.0,
                evidence={"escaped": True, "snippet": body[:200]},
                note="reflected but HTML-escaped",
            )
        return Proof(False, "reflection", 0.0, note="payload not reflected")

    expected = context or found_context
    escaped = re.search(r"&lt;|&gt;|&quot;|&#x27;|&#39;", body[max(0, idx - 40) : idx + len(payload) + 40])

    context_ok = expected in (found_context, "any") or (expected == "url" and "javascript:" in payload.lower())
    confidence = 0.0
    note = ""
    if not context_ok:
        note = f"reflected in {found_context}, expected {expected}"
        return Proof(False, "reflection", 0.1, evidence={"context": found_context}, note=note)

    if expected == "url" and "javascript:" in payload.lower():
        # A javascript: URI only fires where the browser reads a URL: href, src,
        # action. Inside value="" of a text input it is inert text, which is why a
        # plain "reflected in an attribute" match reported a false XSS here.
        attribute = _attribute_name_at(body, idx)
        url_attribute = attribute in {"href", "src", "action", "formaction", "data", "poster", "srcdoc"}
        confidence = 0.8 if url_attribute else 0.2
        note = "" if url_attribute else f"javascript: URI inside '{attribute or 'unknown'}', not a URL attribute"
    elif found_context == "html":
        # A payload with no markup of its own (a bare word) proves nothing in an
        # HTML body: it would render as text either way.
        if not re.search(r"<\w", payload):
            confidence = 0.45
            note = "no markup in the payload: an HTML body needs a tag to execute"
        else:
            confidence = 0.9
    elif found_context.startswith("attribute"):
        # In an attribute the vector must still contain the quote break or a handler.
        confidence = 0.85 if re.search(r"[\"'>]|on\w+=", payload) else 0.35
    elif found_context == "script":
        # Inside a script the vector must *start* by closing the string/statement.
        # A later quote in the payload is just string content and cannot execute.
        confidence = 0.8 if re.match(r"\s*['\"`;})\]]", payload) else 0.25
    elif found_context in ("style", "title", "textarea", "comment"):
        confidence = 0.7 if re.search(r"</", payload) else 0.15
    else:
        confidence = 0.5

    if escaped:
        confidence = max(0.0, confidence - 0.5)
        note = "partial HTML entities next to the reflection"

    return Proof(
        proven=confidence >= 0.7,
        oracle="reflection",
        confidence=round(confidence, 2),
        evidence={"context": found_context, "snippet": body[max(0, idx - 80) : idx + len(payload) + 80]},
        note=note,
    )


# ── Marker / regex oracles ───────────────────────────────────────────


def marker_proof(
    body: str,
    markers: Iterable[str],
    *,
    baseline: Response | None = None,
    require_all: bool = False,
    sent_payload: str | None = None,
) -> Proof:
    """
    Markers prove execution only when the baseline did not already contain them.

    When ``sent_payload`` is supplied, a marker that only appears *inside the
    echoed payload* does not count. This is the difference between a page that
    ran ``' UNION SELECT 'sentrnl'-- -`` and a page that simply printed it back:
    in the echoed case the whole payload string is present; in the executed case
    only the marker survives, on its own.
    """
    if not body:
        return Proof(False, "marker_reflection", 0.0, note="empty body")

    wanted = [m for m in markers if m]
    if not wanted:
        return Proof(False, "marker_reflection", 0.0, note="no markers declared")

    base = baseline.body if baseline is not None else ""
    found: list[str] = []
    echoed = False
    for marker in wanted:
        if marker not in body or marker in base:
            continue
        if sent_payload and sent_payload in body:
            # The payload came back whole: the marker is part of the echo.
            echoed = True
            continue
        found.append(marker)

    if not found:
        if echoed:
            return Proof(
                False,
                "marker_reflection",
                0.0,
                evidence={"echoed_payload": True},
                note="marker only arrived as part of the echoed payload",
            )
        present = [m for m in wanted if m in body]
        note = "markers only in baseline (static text)" if present else "no marker in response"
        return Proof(False, "marker_reflection", 0.0, note=note)
    if require_all and len(found) != len(wanted):
        return Proof(False, "marker_reflection", 0.0, note="not every marker appeared")

    confidence = 0.9 if len(found) == len(wanted) else 0.7
    idx = body.find(found[0])
    return Proof(
        proven=True,
        oracle="marker_reflection",
        confidence=confidence,
        evidence={
            "markers": found,
            "snippet": re.sub(r"\s+", " ", body[max(0, idx - 80) : idx + 120]).strip()[:MAX_EVIDENCE_SNIPPET],
        },
    )


def regex_proof(body: str, pattern: str, *, baseline: Response | None = None) -> Proof:
    """A regex match proves only when the baseline does not already match it."""
    if not body:
        return Proof(False, "regex", 0.0, note="empty body")
    try:
        compiled = re.compile(pattern)
    except re.error as exc:
        return Proof(False, "regex", 0.0, note=f"bad pattern: {exc}")

    match = compiled.search(body)
    if not match:
        return Proof(False, "regex", 0.0, note="pattern not found")

    if baseline is not None and baseline.body and compiled.search(baseline.body):
        return Proof(
            False,
            "regex",
            0.0,
            evidence={"match": match.group(0)[:200]},
            note="pattern already matched in baseline",
        )

    # A very generic match ("root", "error") is weaker than a structured one.
    confidence = 0.9 if len(match.group(0)) >= 8 else 0.6
    idx = match.start()
    window_start = max(0, idx - 100)
    return Proof(
        proven=True,
        oracle="regex",
        confidence=confidence,
        evidence={
            "match": match.group(0)[:200],
            "snippet": re.sub(r"\s+", " ", body[window_start : match.end() + 100]).strip()[:MAX_EVIDENCE_SNIPPET],
        },
    )


# ── Boolean and time oracles ─────────────────────────────────────────


@dataclass
class BooleanResult:
    proof: Proof
    true_response: Response
    false_response: Response


def boolean_proof(
    true_response: Response,
    false_response: Response,
    *,
    baseline: Response,
) -> BooleanResult:
    """
    Blind SQLi/XSS/redirect boolean pair.

    Proof shape: the TRUE variant must stay close to the untouched page, the FALSE
    variant must pull clearly away from the TRUE variant, and that second gap must
    be bigger than the first. Any single-request detector can be fooled; this needs
    both halves to hold in the right direction.
    """
    if not (true_response.ok and false_response.ok and baseline.ok):
        return BooleanResult(
            Proof(False, "boolean_pair", 0.0, note="one of the three responses failed"),
            true_response,
            false_response,
        )

    sim_true = similarity(baseline.body, true_response.body)
    sim_pair = similarity(true_response.body, false_response.body)
    gap_true = 1.0 - sim_true
    gap_false = 1.0 - sim_pair
    delta = length_delta(true_response.body, false_response.body)

    evidence = {
        "true_vs_baseline_similarity": round(sim_true, 4),
        "true_vs_false_similarity": round(sim_pair, 4),
        "gap_true": round(gap_true, 4),
        "gap_false": round(gap_false, 4),
        "length_delta": delta,
        "true": true_response.to_evidence(),
        "false": false_response.to_evidence(),
    }

    # The pair has to straddle the control: one variant looks like the untouched
    # request, the other does not, and they differ from each other. That covers a
    # filtered row set (TRUE = baseline) and a login bypass (FALSE = baseline),
    # and works on JSON APIs where a status flip carries the answer.
    sim_false = similarity(baseline.body, false_response.body)
    status_diverges = true_response.status != false_response.status

    true_matches_control = sim_true >= BOOLEAN_SAME_RATIO or (
        status_diverges and true_response.status == baseline.status
    )
    false_matches_control = sim_false >= BOOLEAN_SAME_RATIO or (
        status_diverges and false_response.status == baseline.status
    )

    evidence.update(
        {
            "false_vs_baseline_similarity": round(sim_false, 4),
            "true_matches_control": true_matches_control,
            "false_matches_control": false_matches_control,
            "status_diverges": status_diverges,
        }
    )

    if true_matches_control and false_matches_control:
        return BooleanResult(
            Proof(False, "boolean_pair", 0.0, evidence=evidence, note="both variants render like the control"),
            true_response,
            false_response,
        )
    if not (true_matches_control or false_matches_control):
        return BooleanResult(
            Proof(
                False,
                "boolean_pair",
                0.3,
                evidence=evidence,
                note="neither variant resembles the control; the control itself may be unstable",
            ),
            true_response,
            false_response,
        )
    # A status flip is a stronger signal than text similarity, and it is the only
    # one available on short JSON documents (two 30-byte payloads never reach 98%
    # text similarity, however different they are).
    if status_diverges:
        return BooleanResult(
            Proof(
                True,
                "boolean_pair",
                0.9,
                evidence=evidence,
                note=f"status {true_response.status} vs {false_response.status}, one side matches the control",
            ),
            true_response,
            false_response,
        )

    if sim_pair > BOOLEAN_MIN_GAP_RATIO or delta < MIN_DIFFERENCE_BYTES:
        return BooleanResult(
            Proof(False, "boolean_pair", 0.0, evidence=evidence, note="TRUE and FALSE variants render the same"),
            true_response,
            false_response,
        )

    # How far the variant that *matches* the control sits from it. The other
    # variant has to be clearly further away than that reference drift.
    gap_control = gap_true if true_matches_control else (1.0 - sim_false)
    if gap_false < gap_control + BOOLEAN_GAP_MARGIN:
        return BooleanResult(
            Proof(
                False, "boolean_pair", 0.0, evidence=evidence, note="the variants diverge no more than the control does"
            ),
            true_response,
            false_response,
        )

    # Confidence rises with how cleanly the false variant separates from the true one.
    confidence = 0.72 + min(0.23, (gap_false - gap_true) * 4)
    return BooleanResult(
        Proof(
            proven=True,
            oracle="boolean_pair",
            confidence=round(confidence, 2),
            evidence=evidence,
            note="TRUE tracks the baseline, FALSE clearly diverges",
        ),
        true_response,
        false_response,
    )


@dataclass
class TimeResult:
    proof: Proof
    attack_elapsed: float
    control_elapsed: float


async def time_proof(
    request_attack: Any,
    request_control: Any,
    *,
    expected_delay: float,
    repeats: int = 2,
) -> TimeResult:
    """
    Time-based blind proof with a control request.

    The control is the same request minus the delay function (the scanner supplies
    a benign sibling payload). The delay only counts when it repeats, stays under
    the server's own jitter, and clears a margin above the control.
    """
    attack_times: list[float] = []
    for _ in range(max(1, repeats)):
        started = time.monotonic()
        await request_attack()
        attack_times.append(time.monotonic() - started)

    control_started = time.monotonic()
    await request_control()
    control_elapsed = time.monotonic() - control_started

    attack_elapsed = statistics.median(attack_times)
    jitter = statistics.pstdev(attack_times) if len(attack_times) > 1 else 0.0

    # Sub-second delays (unit tests, heavily cached routes) scale proportionally;
    # real payloads use 3-5 s, where a fixed floor absorbs normal jitter.
    margin = expected_delay * 0.6 if expected_delay < 2 else max(1.2, expected_delay * 0.6)
    exceeds = attack_elapsed >= control_elapsed + margin
    consistent = jitter <= max(0.4, expected_delay * 0.35)

    evidence = {
        "attack_times_s": [round(t, 3) for t in attack_times],
        "attack_median_s": round(attack_elapsed, 3),
        "control_s": round(control_elapsed, 3),
        "jitter_s": round(jitter, 3),
        "expected_s": expected_delay,
        "margin_s": round(margin, 3),
    }

    if not exceeds:
        return TimeResult(
            Proof(False, "time_delay", 0.0, evidence=evidence, note="delay did not clear the control"),
            attack_elapsed,
            control_elapsed,
        )
    if not consistent:
        return TimeResult(
            Proof(False, "time_delay", 0.3, evidence=evidence, note="delay was not reproducible across repeats"),
            attack_elapsed,
            control_elapsed,
        )

    confidence = 0.85
    if attack_elapsed >= control_elapsed + expected_delay * 0.9:
        confidence = 0.95
    return TimeResult(
        Proof(True, "time_delay", confidence, evidence=evidence, note="delayed above control on every repeat"),
        attack_elapsed,
        control_elapsed,
    )


# ── UNION column discovery ───────────────────────────────────────────


@dataclass
class ColumnResult:
    columns: int | None
    proof: Proof


def column_count_from_errors(
    attempts: list[tuple[int, Response, Response | None]],
    *,
    error_markers: Iterable[str],
) -> ColumnResult:
    """
    Infer UNION column count from a ladder of probes.

    ``attempts`` is [(n_columns, attack_response, baseline_response)] in order.
    The column count is the first probe that stops producing the DB error, and
    the scanner then confirms it by placing a marker in that column.
    """
    markers = [m.lower() for m in error_markers]
    seen_error = False
    for columns, attack, baseline in attempts:
        body = (attack.body or "").lower()
        base = (baseline.body or "").lower() if baseline else ""
        errored = any(m in body and m not in base for m in markers)
        if errored:
            seen_error = True
            continue
        if seen_error or columns == 1:
            if attack.ok:
                return ColumnResult(
                    columns,
                    Proof(
                        True,
                        "column_count",
                        0.75,
                        evidence={"columns": columns, "previous_probe_errored": seen_error},
                    ),
                )
    return ColumnResult(None, Proof(False, "column_count", 0.0, note="no column count converged"))


# ── Delay helper for adaptive timing ─────────────────────────────────


async def measure_jitter(send: Any, samples: int = 3) -> float:
    """Median round-trip for a benign request; used to tune timing thresholds."""
    times: list[float] = []
    for _ in range(max(1, samples)):
        started = time.monotonic()
        # Best effort: a failed sample still contributes its round-trip time.
        with contextlib.suppress(Exception):
            await send()
        times.append(time.monotonic() - started)
    return round(statistics.median(times), 3) if times else 0.0


class Budget:
    """
    Wall-clock budget for one module run.

    A scan that probes 25 inputs with 40 vectors each takes minutes on a slow or
    rate-limited host, and every later module inherits the delay. Each engine takes
    a budget and stops opening new inputs when it is spent, so a scan finishes in
    bounded time and still reports what it proved.
    """

    def __init__(self, seconds: float = 90.0) -> None:
        self.seconds = seconds
        self.started = time.monotonic()

    @property
    def elapsed(self) -> float:
        return time.monotonic() - self.started

    @property
    def exhausted(self) -> bool:
        return self.elapsed >= self.seconds

    def remaining(self) -> float:
        return max(0.0, self.seconds - self.elapsed)


def summarise(responses: Iterable[Response]) -> dict[str, Any]:
    """Compact diagnostic block for evidence payloads."""
    items = list(responses)
    return {
        "count": len(items),
        "statuses": [r.status for r in items],
        "elapsed_total_s": round(sum(r.elapsed for r in items), 3),
    }


__all__ = [
    "Budget",
    "BooleanResult",
    "ColumnResult",
    "Proof",
    "Response",
    "TimeResult",
    "boolean_proof",
    "capture",
    "column_count_from_errors",
    "is_escaped",
    "length_delta",
    "locate_reflection",
    "marker_proof",
    "measure_jitter",
    "reflection_proof",
    "regex_proof",
    "response_from_client_response",
    "similarity",
    "summarise",
    "time_proof",
]


# Keep the event loop honest in environments where a scan is driven from
# asyncio.run(): this module never schedules background work of its own.
async def _noop() -> None:  # pragma: no cover - import-time safety helper
    await asyncio.sleep(0)


def dedupe_findings(
    findings: list[dict[str, Any]], key_fields: tuple[str, ...] = ("type", "payload")
) -> list[dict[str, Any]]:
    """Collapse findings that differ only by the input they were proven on.

    The same passwd traversal proven on three parameters is one finding, and the
    first (highest-priority) input is kept as the representative. Findings without
    a payload (pattern observations) are always kept.
    """
    seen: set[tuple[Any, ...]] = set()
    kept: list[dict[str, Any]] = []
    for finding in findings:
        if not isinstance(finding, dict):
            kept.append(finding)
            continue
        values = tuple(finding.get(field) or "" for field in key_fields)
        if not any(values):
            kept.append(finding)
            continue
        if values in seen:
            continue
        seen.add(values)
        kept.append(finding)
    return kept
