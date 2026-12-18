"""Page-level modules on crawled URLs: findings say where they are, status follows them."""

from __future__ import annotations

from sentinel_dast.core.config import Config
from sentinel_dast.core.scanner_engine import PAGE_MODULE_TARGETS, ScannerEngine


class _OnlyOnApi:
    """A module that finds one issue, without a url field, only on /api/ URLs."""

    def __init__(self) -> None:
        self.scanned: list[str] = []

    async def scan(self, url, progress_callback=None):
        self.scanned.append(url)
        vulns = [{"type": "cors_reflection", "severity": "medium"}] if "/api/" in url else []
        return {"status": "Vulnerable" if vulns else "Secure", "details": "Tested.", "vulnerabilities": vulns}


async def _run(monkeypatch, crawl: bool):
    from sentinel_dast.core import injection

    async def fake_targets(client, url, kind, **_):
        assert kind == PAGE_MODULE_TARGETS["cors_scanner"]
        return ["https://app.test/api/a", "https://app.test/api/b"]

    monkeypatch.setattr(injection, "crawl_targets", fake_targets)
    engine = ScannerEngine(Config())
    module = _OnlyOnApi()
    engine._module_cache["cors_scanner"] = module
    engine.get_module = lambda module_id: module  # type: ignore[method-assign]
    engine.crawl = crawl
    return await engine._run_module("cors_scanner", "https://app.test/", None), module


async def test_crawled_urls_add_findings_with_their_url(monkeypatch):
    result, module = await _run(monkeypatch, crawl=True)
    assert module.scanned == ["https://app.test/", "https://app.test/api/a", "https://app.test/api/b"]
    assert [v["url"] for v in result.vulnerabilities] == ["https://app.test/api/a", "https://app.test/api/b"]
    assert result.status == "Vulnerable", "a finding on a crawled URL is a finding"
    assert result.risk_level == "medium"
    assert result.evidence["crawled_targets"] == ["https://app.test/api/a", "https://app.test/api/b"]


async def test_without_crawl_only_the_target_is_scanned(monkeypatch):
    result, module = await _run(monkeypatch, crawl=False)
    assert module.scanned == ["https://app.test/"]
    assert result.status == "Secure" and result.vulnerabilities == []
