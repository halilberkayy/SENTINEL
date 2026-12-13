"""Unit tests for multi-language repo_audit module and enhanced offline reports."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sentinel_dast.blueteam.repo_audit import audit_repository, repo_audit_to_scan_dict
from sentinel_dast.reporting.offline_report import (
    render_markdown_report,
    render_pdf_report,
    render_plain_txt_report,
)
from sentinel_dast.web.app import app as dashboard_app


def _build_synthetic_repo(tmp_path: Path) -> Path:
    # 1. Next.js unguarded & guarded routes + Server Action
    (tmp_path / "app" / "api" / "orders").mkdir(parents=True)
    (tmp_path / "app" / "api" / "orders" / "route.ts").write_text(
        "export async function GET(req: Request) { return Response.json({ ok: true }); }\n"
        "export async function DELETE(req: Request) { return Response.json({ deleted: true }); }\n",
        encoding="utf-8",
    )
    (tmp_path / "app" / "api" / "admin").mkdir(parents=True)
    (tmp_path / "app" / "api" / "admin" / "route.ts").write_text(
        "import { getServerSession } from 'next-auth';\n"
        "export async function POST() { const s = await getServerSession(); return Response.json({ s }); }\n",
        encoding="utf-8",
    )
    (tmp_path / "app" / "actions.ts").write_text(
        "'use server';\nexport async function updatePrice(id: string) { return id; }\n",
        encoding="utf-8",
    )

    # 2. Multi-language static patterns (SQL concat, unverified JWT, localStorage token, relaxed cookie)
    (tmp_path / "src").mkdir(parents=True)
    (tmp_path / "src" / "legacy.ts").write_text(
        "const q = db.query(`SELECT * FROM users WHERE id = ${req.params.id}`);\n"
        "const payload = jwt.decode(token);\n"
        "localStorage.setItem('auth_token', token);\n"
        "res.cookie('sid', val, { httpOnly: false, sameSite: 'none' });\n",
        encoding="utf-8",
    )

    # 3. Synthetic secret candidate + tracked .env
    (tmp_path / ".env").write_text("DATABASE_URL=postgres://local\n", encoding="utf-8")
    (tmp_path / "src" / "config.js").write_text(
        'const awsKey = "AKIAIOSFODNN7REALKEY";\n',
        encoding="utf-8",
    )

    # 4. Supply chain: package.json with postinstall + git dep + missing lockfile + unpinned requirements.txt
    (tmp_path / "package.json").write_text(
        '{"name":"synth-app","scripts":{"postinstall":"node setup.js"},"dependencies":{"badpkg":"git+https://evil.example/pkg.git"}}\n',
        encoding="utf-8",
    )
    (tmp_path / "requirements.txt").write_text("requests>=2.31.0\n", encoding="utf-8")

    # 5. GitHub Actions workflow risks
    (tmp_path / ".github" / "workflows").mkdir(parents=True)
    (tmp_path / ".github" / "workflows" / "bad.yml").write_text(
        "name: Bad CI\n"
        "on: [pull_request_target]\n"
        "jobs:\n"
        "  build:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - uses: thirdparty/custom-action@v1\n"
        '      - run: echo "${{ github.event.pull_request.title }}"\n',
        encoding="utf-8",
    )
    return tmp_path


def test_audit_repository_covers_all_five_axes(tmp_path: Path) -> None:
    repo = _build_synthetic_repo(tmp_path)
    result = audit_repository(repo)

    assert result["files_scanned"] >= 7
    assert result["score"] < 100

    # 1. Endpoints & auth guard inventory
    ep = result["endpoints"]
    assert ep["total"] >= 3
    assert ep["unguarded_count"] >= 2
    assert ep["guarded_count"] >= 1

    # 2. Multi-language static patterns
    static_titles = {f["title"] for f in result["static_findings"]}
    assert "SQL string concatenation" in static_titles
    assert "Unverified JWT decode / alg=none" in static_titles
    assert "Sensitive token stored in browser WebStorage" in static_titles
    assert "Relaxed cookie flags" in static_titles

    # 3. Secrets & .env (masked, raw secret value never exposed)
    assert ".env" in result["secrets"]["tracked_env_files"]
    assert len(result["secrets"]["masked_candidates"]) >= 1
    assert "AKIAIOSFODNN7REALKEY" not in str(result["secrets"]["masked_candidates"])
    assert "AKIA…" in result["secrets"]["masked_candidates"][0]["masked_value"]

    # 4. Supply chain
    sc = result["supply_chain"]
    assert any(s["hook"] == "postinstall" for s in sc["install_scripts"])
    assert any(d["dependency"] == "badpkg" for d in sc["odd_dependencies"])
    assert any("lockfile" in n["message"].lower() for n in sc["notes"])
    assert any("unpinned" in n["message"].lower() for n in sc["notes"])

    # 5. CI/CD workflows
    ci_titles = {c["title"] for c in result["ci_cd"]}
    assert "pull_request_target workflow trigger" in ci_titles
    assert "Missing top-level permissions block in workflow" in ci_titles
    assert "Third-party GitHub Action not pinned to commit SHA" in ci_titles
    assert "Untrusted GitHub event expression interpolation" in ci_titles

    # 6. Offline PDF/MD/TXT conversion includes Top 3 Priority Fixes & Not Tested / Out of Scope
    scan_dict = repo_audit_to_scan_dict(result)
    md = render_markdown_report(scan_dict)
    txt = render_plain_txt_report(scan_dict)
    pdf = render_pdf_report(scan_dict)

    assert "## Top 3 Priority Fixes" in md
    assert "## Not Tested / Out of Scope" in md
    assert "TOP 3 PRIORITY FIXES" in txt
    assert "NOT TESTED / OUT OF SCOPE" in txt
    assert pdf.startswith(b"%PDF-")


def test_blueteam_repo_audit_api_and_offline_exports(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for var in (
        "SENTINEL_WEB_ALLOW_REMOTE",
        "SENTINEL_WEB_REQUIRE_AUTH",
        "SENTINEL_WEB_AUTH_TOKEN",
        "SENTINEL_JWT_SECRET",
        "JWT_SECRET_KEY",
    ):
        monkeypatch.delenv(var, raising=False)

    repo = _build_synthetic_repo(tmp_path)
    client = TestClient(dashboard_app, base_url="http://127.0.0.1")

    res = client.post("/api/v1/blueteam/repo-audit", json={"path": str(repo)})
    assert res.status_code == 200
    data = res.json()
    assert data["endpoints"]["unguarded_count"] >= 2
    assert len(data["ci_cd"]) >= 3

    for fmt, expected_ct in (("pdf", "application/pdf"), ("md", "text/markdown"), ("txt", "text/plain")):
        exp = client.post(f"/api/v1/blueteam/repo-audit/export?format={fmt}", json={"path": str(repo)})
        assert exp.status_code == 200
        assert exp.headers["content-type"].startswith(expected_ct)
        if fmt == "pdf":
            assert exp.content.startswith(b"%PDF-")
        else:
            assert "NOT TESTED / OUT OF SCOPE" in exp.text.upper()


def test_sentinel_audit_cli_offline_exports_and_ci_gate(tmp_path: Path) -> None:
    from click.testing import CliRunner

    from sentinel_dast.cli.audit_cli import main as audit_cli_main

    repo = _build_synthetic_repo(tmp_path)
    out_pdf = tmp_path / "out" / "audit.pdf"
    out_md = tmp_path / "out" / "audit.md"
    out_txt = tmp_path / "out" / "audit.txt"

    runner = CliRunner()

    res_table = runner.invoke(audit_cli_main, [str(repo)])
    assert res_table.exit_code == 0
    assert "SENTINEL Repo Security Audit" in res_table.output

    res_pdf = runner.invoke(audit_cli_main, [str(repo), "--format", "pdf", "--out", str(out_pdf)])
    assert res_pdf.exit_code == 0
    assert out_pdf.exists() and out_pdf.read_bytes().startswith(b"%PDF-")

    res_md = runner.invoke(audit_cli_main, [str(repo), "--format", "md", "--out", str(out_md)])
    assert res_md.exit_code == 0
    assert "## Top 3 Priority Fixes" in out_md.read_text(encoding="utf-8")

    res_txt = runner.invoke(audit_cli_main, [str(repo), "--format", "txt", "--out", str(out_txt)])
    assert res_txt.exit_code == 0
    assert "NOT TESTED / OUT OF SCOPE" in out_txt.read_text(encoding="utf-8")

    res_gate = runner.invoke(audit_cli_main, [str(repo), "--format", "json", "--fail-on", "critical"])
    assert res_gate.exit_code == 1
