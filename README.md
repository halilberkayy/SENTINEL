# SENTINEL

**Scope-locked Enterprise Security Operations Platform (Red + Blue) for authorized testing and defense.** SENTINEL keeps every request on your authorized scope, verifies findings with evidence, separates free Blue Team defense from **Ed25519 cryptographically licensed** active assessments, and orchestrates multi-stage corporate playbooks from a single Web Console, CLI, REST API, or GitHub Action.

[![CI](https://github.com/halilberkayy/SENTINEL/actions/workflows/ci.yml/badge.svg)](https://github.com/halilberkayy/SENTINEL/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12-blue.svg)](https://python.org)
[![License: Dual-Tier Proprietary](https://img.shields.io/badge/license-Dual--Tier%20Proprietary-red.svg)](LICENSE)

[Türkçe README](docs/README.tr.md) · [2026 Yönetici & Lisanslama Rehberi (PDF)](docs/SENTINEL_Kullanim_ve_Lisans_Rehberi_2026.pdf)

> ⚠️ **MANDATORY LEGAL & ETHICAL NOTICE:** Scan and assess **ONLY** systems you own, have signed written Rules of Engagement (RoE) for, or that fall strictly within an active bug bounty scope. Unauthorized scanning or active testing violates local and international cybercrime laws (including CFAA, TCK 243/244, Computer Misuse Act). Active/offensive modules are cryptographically gated via Ed25519 licenses issued strictly to vetted, authorized cybersecurity professionals.

![SENTINEL 2026 Security Operations Overview](docs/images/web-interface.png)

---

## Core Capabilities (2026 Edition)

- **Ed25519 Dual-Tier Licensing (`sentinel-license`):**
  - **20 Defensive & Passive Modules + Full Blue Team Workbench** are free and work out-of-the-box without a license.
  - **32 Active / Offensive Modules & 3rd-Party Toolchain Wrappers** (`nmap`, `nuclei`, `ffuf`, `gobuster`, `nikto`) require a cryptographically signed `SENTINEL-LIC-V1` Ed25519 token with expiration, optional domain-scope lock (`--domain`), and revocation support (`revoked_licenses.json`).
- **8 Autonomous Corporate Playbooks (`sentinel-playbook`):** Multi-stage sequential scenarios (`Stage 1 → Stage 2 → Stage 3 → Stage 4`) with live WebSocket timelines, automated False-Positive Critic deduplication, Hardening score, CISA KEV 2026 matching, SIEM/WAF rule generation, and SHA-256 Evidence Vault storage.
- **2026 Threat Intelligence & Standards:** Live **CISA KEV (BOD 26-04)** advisory feed & stack matcher, **OWASP Web Top 10:2025**, **OWASP LLM/GenAI Top 10:2025**, passive `ai_surface_scanner` (`/v1/models`, Ollama `/api/tags`, `/mcp`, `/metrics`, `/actuator/env`, `/debug/pprof/`), and inline **MITRE ATT&CK Coverage Matrix** (14 tactics, 54 mapped rules).
- **Complete Blue Team Workbench (Free):**
  - Active Hardening Analyzer (Headers, TLS, HTTP→HTTPS redirect, Subresource Integrity SRI, DNS SPF/DMARC/CAA, RFC 9116 `security.txt`)
  - Python AST Taint SAST, High-Entropy Secret Scanner, Dockerfile/Kubernetes/Terraform IaC Audit + 3rd-party tools (`trivy`, `gitleaks`, `semgrep`, `checkov`, `osv-scanner`, `pip-audit`, `grype`)
  - Apache/Nginx & JSON Access Log Threat Analyzer with auto-generated `ufw` / `nginx deny` rules
  - Sigma SIEM (YAML), ModSecurity WAF, and Nginx Hardening Rule Generator
  - Content-addressed **SHA-256 Evidence Vault** with automatic secret redaction and optional Fernet encryption
- **Regression Diff & Multi-Format Exports:** Compare any two persisted scans (`GET /api/scans/diff/{a}/{b}`) and export reports in `JSON`, `SARIF`, `Markdown`, or `HTML`.

![SENTINEL Autonomous Corporate Playbooks](docs/images/playbooks.png)

---

## Quick Start

Python 3.10+ required:

```bash
git clone https://github.com/halilberkayy/SENTINEL.git
cd SENTINEL
pip install -e .

# Launch the Web Console (http://127.0.0.1:8000)
python3 web_app.py

# Run a free defensive baseline scan from CLI
sentinel -u https://example.com --profile bounty --no-interactive

# List or run autonomous corporate playbooks
sentinel-playbook list
sentinel-playbook run corporate_perimeter_audit -u https://example.com
```

### Admin & Professional Licensing (`sentinel-license`)

```bash
# Admin one-step setup (generates Ed25519 keypair + activates Enterprise Admin license locally)
sentinel-license admin-init --holder "Admin Name" --email "admin@company.com"

# Issue a scoped offensive license to an authorized cybersecurity professional
sentinel-license issue \
  --holder "Authorized Specialist" \
  --email "specialist@company.com" \
  --org "Security Team" \
  --days 90 \
  --domain "target.company.com" --domain "*.target.company.com"

# Track issued licenses or revoke immediately
sentinel-license list-issued
sentinel-license revoke LIC-XXXXXXXXXXXX --reason "Engagement ended"
```

> 🔒 **Security Rule:** Never share or commit `config/license_private.pem`. Distribute only `config/license_public.pem` with the application and deliver each specialist's signed `SENTINEL-LIC-V1...` token securely.

---

## Autonomous Corporate Playbooks

| Playbook ID | Scenario | Stages | Modules | Tier |
|---|---|---:|---:|---|
| `corporate_perimeter_audit` | External Attack Surface & Hardening | 4 | 13 | Defensive (Free) |
| `ai_llm_cloud_audit` | 2026 AI/LLM, MCP & Cloud-Native Audit | 3 | 9 | Defensive (Free) |
| `compliance_owasp_baseline` | ISO 27001 / KVKK / PCI-DSS Pre-Audit | 3 | 11 | Defensive (Free) |
| `api_posture_review` | REST & GraphQL API Review (Passive) | 2 | 7 | Defensive (Free) |
| `corporate_web_pentest` | Authorized OWASP Top 10 Full Pentest | 3 | 14 | PRO (Ed25519 License) |
| `api_microservices_pentest` | Authorized REST / GraphQL / gRPC / WS Pentest | 3 | 13 | PRO (Ed25519 License) |
| `infra_network_edge_pentest` | Server, Edge & 3rd-Party Toolchain (`nmap`/`nuclei`/`ffuf`) | 3 | 10 | PRO (Ed25519 License) |
| `fintech_ecommerce_pentest` | FinTech & E-Commerce Auth, Race & Payment Security | 3 | 14 | PRO (Ed25519 License) |

![SENTINEL MITRE ATT&CK Coverage Matrix](docs/images/mitre-matrix.png)

---

## Out of Scope by Design

Webshell deployment, data extraction, password cracking, persistence implants, C2, and traffic obfuscation are explicitly out of scope. SENTINEL identifies, verifies, correlates, and reports; it does not weaponize.

## Development & Verification

```bash
poetry run ruff check src tests
poetry run black --check src tests
poetry run pytest tests/ -o addopts= -q
```

Security disclosures: [SECURITY.md](SECURITY.md) · Design System: [DESIGN.md](DESIGN.md)

## License

[SENTINEL Dual-Tier Source-Available & Commercial License](LICENSE) © 2024–2026 Halil Berkay Şahin. All Rights Reserved.
