/**
 * SENTINEL Web Dashboard
 */

document.addEventListener('DOMContentLoaded', () => {
    // State
    let selectedModules = new Set();
    let ws = null;
    let vulnCounter = 0;
    let currentScanId = localStorage.getItem('sentinel_latest_scan_id');
    let currentPocData = null;
    let currentScanResults = [];
    let totalExpectedModules = 0;
    let completedModulesCount = 0;
    let completedModulesSet = new Set();
    let scanHistory = JSON.parse(localStorage.getItem('sentinel_archives') || '[]');
    const launchTime = Date.now();

    // Elements
    const modulesGrid = document.getElementById('modules-grid');
    const startBtn = document.getElementById('start-scan-btn');
    const targetUrlInput = document.getElementById('target-url');
    const resultsSection = document.getElementById('results-section');
    const logViewer = document.getElementById('log-viewer');
    const progressPercent = document.getElementById('progress-percent');
    const progressLine = document.getElementById('progress-line');
    const vulnCountEl = document.getElementById('vuln-count');
    const activeModEl = document.getElementById('active-mod');
    const findingsGrid = document.getElementById('findings-grid');
    const aiIntelSection = document.getElementById('ai-intel-section');
    const aiReportContainer = document.getElementById('ai-report-container');
    const aiReportContent = document.getElementById('ai-report-content');
    const aiLoading = document.getElementById('ai-loading');
    const aiLanguage = document.getElementById('ai-language');
    const pocModal = document.getElementById('poc-modal');
    const pocCode = document.getElementById('poc-code');
    const autoToggle = document.getElementById('auto-toggle');
    const alertsBanner = document.getElementById('alerts-banner');

    // Auto mode: discover endpoints then chain follow-up scans (modules become optional).
    autoToggle?.addEventListener('click', () => autoToggle.classList.toggle('active'));

    // ── Toast Notifications ─────────────────────────
    function showToast(message, title = 'Notice', type = 'info', duration = 5000) {
        const container = document.getElementById('toast-container');
        if (!container) return;

        const toast = document.createElement('div');
        toast.className = `toast ${type}`;

        const icons = {
            success: 'fa-circle-check', error: 'fa-triangle-exclamation',
            warning: 'fa-circle-exclamation', info: 'fa-circle-info'
        };

        toast.innerHTML = `
            <div class="toast-icon"><i class="fa-solid ${icons[type] || icons.info}"></i></div>
            <div class="toast-content">
                <div class="toast-title">${escapeHtml(title)}</div>
                <div class="toast-msg">${escapeHtml(message)}</div>
            </div>
            <div class="toast-close">&times;</div>
        `;

        container.appendChild(toast);
        const close = () => { toast.classList.add('closing'); setTimeout(() => toast.remove(), 400); };
        toast.querySelector('.toast-close').onclick = close;
        if (duration > 0) setTimeout(close, duration);
    }

    // ── Session Timer ───────────────────────────────
    setInterval(() => {
        const diff = Date.now() - launchTime;
        const h = Math.floor(diff / 3600000).toString().padStart(2, '0');
        const m = Math.floor((diff % 3600000) / 60000).toString().padStart(2, '0');
        const s = Math.floor((diff % 60000) / 1000).toString().padStart(2, '0');
        const el = document.getElementById('session-clock');
        if (el) el.textContent = `${h}:${m}:${s}`;
    }, 1000);

    // ── Navigation & Breadcrumb ─────────────────────
    function navigateToView(target, subtabId = null) {
        const link = document.querySelector(`.nav-item[data-target="${target}"]`);
        document.querySelectorAll('.nav-item').forEach(l => l.classList.remove('active'));
        document.querySelectorAll('.view').forEach(v => v.classList.remove('active'));
        if (link) {
            link.classList.add('active');
            const crumb = document.getElementById('topbar-crumb');
            if (crumb) crumb.textContent = link.dataset.label || link.textContent.trim();
        }
        const view = document.getElementById(target);
        if (view) view.classList.add('active');

        if (target === 'overview-view') loadOverview();
        if (target === 'playbooks-view') loadPlaybooks();
        if (target === 'history-view') { loadScanHistory(); populateDiffSelectors(); }
        if (target === 'engagements-view') loadEngagements();
        if (target === 'mitre-view') loadMitreMatrix();
        if (target === 'payloads-view') { renderPayloads('all'); initPayloadCategories(); }
        if (target === 'templates-view') loadTemplates();
        if (target === 'settings-view') { loadSettings(); loadLicenseStatus(); }
        if (target === 'blueteam-view') {
            loadIncidents();
            loadEvidenceVault();
            if (subtabId) switchBlueTeamSubtab(subtabId);
        }
    }

    document.querySelectorAll('.nav-item').forEach(link => {
        link.addEventListener('click', (e) => {
            const target = link.dataset.target;
            if (!target) return;
            e.preventDefault();
            navigateToView(target);
        });
    });

    document.querySelectorAll('[data-jump]').forEach(btn => {
        btn.addEventListener('click', () => navigateToView(btn.dataset.jump));
    });

    // ── Theme Toggle (Dark / Light) ─────────────────
    const savedTheme = localStorage.getItem('sentinel_theme');
    if (savedTheme === 'light') document.documentElement.setAttribute('data-theme', 'light');
    document.getElementById('theme-toggle-btn')?.addEventListener('click', () => {
        const next = document.documentElement.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
        if (next === 'light') document.documentElement.setAttribute('data-theme', 'light');
        else document.documentElement.removeAttribute('data-theme');
        localStorage.setItem('sentinel_theme', next);
    });

    // ── Module Search, Tier Filter & Presets ────────
    let activeTierFilter = 'all';
    function applyModuleFilters() {
        const q = (document.getElementById('module-search')?.value || '').trim().toLowerCase();
        document.querySelectorAll('.mod-unit').forEach(u => {
            const id = (u.dataset.id || '').toLowerCase();
            const name = (u.querySelector('.mod-name')?.textContent || '').toLowerCase();
            const tier = u.dataset.tier || 'defensive';
            const matchText = !q || id.includes(q) || name.includes(q);
            const matchTier = activeTierFilter === 'all' || tier === activeTierFilter;
            u.style.display = (matchText && matchTier) ? '' : 'none';
        });
    }
    document.getElementById('module-search')?.addEventListener('input', applyModuleFilters);
    document.querySelectorAll('[data-tier-filter]').forEach(btn => {
        btn.addEventListener('click', () => {
            document.querySelectorAll('[data-tier-filter]').forEach(b => b.classList.remove('active'));
            btn.classList.add('active');
            activeTierFilter = btn.dataset.tierFilter || 'all';
            applyModuleFilters();
        });
    });

    const PRESET_PROFILES = {
        bounty: ['recon_scanner', 'headers_scanner', 'cors_scanner', 'misconfig', 'security_txt_scanner', 'robots_scanner', 'js_secrets_scanner', 'open_redirect', 'jwt_scanner', 'graphql_scanner'],
        recon: ['recon_scanner', 'subdomain_scanner', 'robots_scanner', 'security_txt_scanner', 'js_secrets_scanner', 'waf_detector', 'headers_scanner'],
        config: ['headers_scanner', 'misconfig', 'cors_scanner', 'csrf_scanner', 'security_txt_scanner', 'robots_scanner', 'cloud_scanner'],
    };
    document.querySelectorAll('[data-preset]').forEach(btn => {
        btn.addEventListener('click', () => {
            const set = new Set(PRESET_PROFILES[btn.dataset.preset] || []);
            selectedModules.clear();
            document.querySelectorAll('.mod-unit').forEach(u => {
                if (set.has(u.dataset.id) && u.dataset.locked !== 'true') {
                    selectedModules.add(u.dataset.id);
                    u.classList.add('active');
                } else {
                    u.classList.remove('active');
                }
            });
            showToast(`Selected ${selectedModules.size} modules (${btn.textContent.trim()}).`, 'Preset', 'info', 3000);
        });
    });

    // ── Module Loading ──────────────────────────────
    async function initializeMatrix() {
        try {
            const response = await fetch('/api/modules');
            const modules = await response.json();
            modulesGrid.innerHTML = '';

            const countEl = document.getElementById('module-count');
            if (countEl) countEl.textContent = modules.length + ' modules';
            const settingsCount = document.getElementById('settings-module-count');
            if (settingsCount) settingsCount.textContent = String(modules.length);

            modules.forEach(mod => {
                const unit = document.createElement('div');
                const locked = mod.locked === true;
                const on = mod.recommended === true && !locked;
                unit.className = on ? 'mod-unit active' : (locked ? 'mod-unit locked' : 'mod-unit');
                unit.dataset.id = mod.id;
                unit.dataset.tier = mod.tier || 'defensive';
                unit.dataset.locked = locked ? 'true' : 'false';
                if (locked) unit.style.opacity = '0.6';
                if (on) selectedModules.add(mod.id);

                const tierBadge = mod.requires_license
                    ? (locked
                        ? '<span style="margin-left:auto;font-size:10px;opacity:0.85" title="Signed license required"><i class="fa-solid fa-lock"></i> Licensed</span>'
                        : '<span style="margin-left:auto;font-size:10px;color:var(--green)" title="License active"><i class="fa-solid fa-unlock"></i> Licensed</span>')
                    : '';

                unit.innerHTML = `
                    <div class="mod-check"></div>
                    <div class="mod-name">${escapeHtml(mod.name)}</div>
                    ${tierBadge}
                `;

                unit.onclick = () => {
                    if (unit.dataset.locked === 'true') {
                        showToast(
                            'Active/offensive modules require an authorized license. Activate your license in Settings (Defensive & Blue Team modules are free).',
                            'License Required',
                            'warning',
                            6000
                        );
                        return;
                    }
                    if (selectedModules.has(mod.id)) {
                        selectedModules.delete(mod.id);
                        unit.classList.remove('active');
                    } else {
                        selectedModules.add(mod.id);
                        unit.classList.add('active');
                    }
                };

                modulesGrid.appendChild(unit);
            });
        } catch (err) {
            log('System', 'Failed to load modules. Check server connection.', 'error');
        }
    }

    document.getElementById('select-all').onclick = () => {
        document.querySelectorAll('.mod-unit').forEach(u => {
            if (u.dataset.locked === 'true') return;
            selectedModules.add(u.dataset.id);
            u.classList.add('active');
        });
    };

    document.getElementById('deselect-all').onclick = () => {
        document.querySelectorAll('.mod-unit').forEach(u => {
            selectedModules.delete(u.dataset.id);
            u.classList.remove('active');
        });
    };

    // ── WebSocket ───────────────────────────────────
    let wsReconnectAttempts = 0;

    function connectWS() {
        const protocol = location.protocol === 'https:' ? 'wss:' : 'ws:';
        try {
            ws = new WebSocket(`${protocol}//${location.host}/ws`);
            ws.onopen = () => { wsReconnectAttempts = 0; log('System', 'Connected to server.', 'success'); };
            ws.onmessage = (e) => { try { processMessage(JSON.parse(e.data)); } catch (_) {} };
            ws.onclose = () => {
                if (wsReconnectAttempts < 10) {
                    wsReconnectAttempts++;
                    setTimeout(connectWS, Math.min(1000 * 2 ** (wsReconnectAttempts - 1), 30000));
                }
            };
        } catch (_) { setTimeout(connectWS, 1000); }
    }
    connectWS();

    function log(source, message, status = 'info') {
        const line = document.createElement('div');
        line.className = `log-line ${status}`;
        const time = new Date().toLocaleTimeString('en-GB', { hour12: false });
        line.innerHTML = `<span class="timestamp">[${time}]</span><span class="caller">${escapeHtml(source)}</span> ${escapeHtml(message)}`;
        logViewer.appendChild(line);
        logViewer.scrollTop = logViewer.scrollHeight;
    }

    function processMessage(data) {
        if (data.type === 'progress') {
            activeModEl.textContent = data.module;
            if ((data.status === 'completed' || data.percentage === 100) && !completedModulesSet.has(data.module)) {
                completedModulesSet.add(data.module);
                completedModulesCount++;
            }
            const pct = totalExpectedModules > 0 ? Math.min((completedModulesCount / totalExpectedModules) * 100, 100) : Math.min(data.percentage, 100);
            progressPercent.textContent = `${Math.round(pct)}%`;
            progressLine.style.transform = `scaleX(${pct / 100})`;
            log(data.module, data.status, 'info');
        } else if (data.type === 'module_result') {
            currentScanResults.push(data);
            renderFindings(currentScanResults);
            if (data.vulnerabilities?.length > 0) {
                log(data.module, `${data.vulnerabilities.length} vulnerability found`, 'error');
            }
        } else if (data.type === 'complete') {
            log('Scan', 'Scan completed.', 'success');
            activeModEl.textContent = 'Done';
            progressLine.style.transform = 'scaleX(1)';
            progressPercent.textContent = '100%';
            currentScanId = data.scan_id;
            localStorage.setItem('sentinel_latest_scan_id', data.scan_id);
            currentScanResults = data.results;
            renderFindings(data.results);
            document.querySelectorAll('.ai-btn').forEach(b => { b.disabled = false; });
            if (aiIntelSection) aiIntelSection.classList.remove('hidden');
            archiveScan({ url: targetUrlInput.value, timestamp: new Date().toLocaleString(), vulns: vulnCounter, scan_id: data.scan_id });
        } else if (data.type === 'alerts') {
            renderAlerts(data.alerts || [], data.dispatch);
        } else if (data.type === 'error') {
            log('Error', data.message, 'error');
            activeModEl.textContent = 'Failed';
        } else if (data.type === 'ai_report') {
            handleAIReport(data);
        } else if (data.type && data.type.startsWith('playbook_')) {
            handlePlaybookEvent(data);
        }
    }

    // ── Alerts ──────────────────────────────────────
    // HTML-escape values that may echo scanned content (targets, finding titles).
    function escapeHtml(str) {
        return String(str ?? '').replace(/[&<>"']/g, c => (
            { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]
        ));
    }

    const ALERT_LABELS = {
        'critical': 'Critical',
        'privilege-escalation': 'Privilege Escalation',
        'cve': 'Known CVE',
    };

    function renderAlerts(alerts, dispatch) {
        if (!alertsBanner || !alerts.length) return;
        const dispatched = dispatch
            ? ` · ${dispatch.incidents || 0} incident(s), webhook: ${escapeHtml(dispatch.webhook || 'n/a')}`
            : '';
        alertsBanner.innerHTML = `
            <div class="alerts-head">
                <span><i class="fa-solid fa-triangle-exclamation"></i> ${alerts.length} alert(s) raised</span>
                <span class="alerts-dispatch">${dispatched}</span>
            </div>
            <div class="alerts-list">
                ${alerts.map(a => `
                    <div class="alert-item alert-${escapeHtml(a.category)}">
                        <span class="alert-cat">${escapeHtml(ALERT_LABELS[a.category] || a.category)}</span>
                        <span class="alert-title">${escapeHtml(a.title)}</span>
                        ${a.module ? `<span class="alert-mod">${escapeHtml(a.module)}</span>` : ''}
                    </div>
                `).join('')}
            </div>`;
        alertsBanner.classList.remove('hidden');
        showToast(`${alerts.length} alert(s): privilege-escalation or known CVE detected.`, 'Alert', 'error', 8000);
        log('Alert', `${alerts.length} alert(s) raised and dispatched.`, 'error');
    }

    // ── Scan Launch ─────────────────────────────────
    startBtn.onclick = async () => {
        const url = targetUrlInput.value.trim();
        const auto = autoToggle?.classList.contains('active') || false;
        if (!url) return showToast('Please enter a target URL.', 'Error', 'error');
        // In auto mode the engine seeds discovery itself, so modules are optional.
        if (!auto && selectedModules.size === 0) return showToast('No modules selected.', 'Error', 'error');

        startBtn.disabled = true;
        startBtn.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> Scanning...';
        resultsSection.classList.remove('hidden');
        if (aiReportContainer) aiReportContainer.style.display = 'none';
        resultsSection.scrollIntoView({ behavior: 'smooth' });

        logViewer.innerHTML = '';
        currentScanResults = [];
        completedModulesCount = 0;
        completedModulesSet = new Set();
        // Auto chains extra modules at runtime, so the final count is unknown up front:
        // fall back to the backend-reported percentage by leaving the expected total at 0.
        totalExpectedModules = auto ? 0 : selectedModules.size;
        document.querySelectorAll('.ai-btn').forEach(b => { b.disabled = true; });
        findingsGrid.innerHTML = '';
        if (alertsBanner) { alertsBanner.innerHTML = ''; alertsBanner.classList.add('hidden'); }
        vulnCounter = 0;
        vulnCountEl.textContent = '0';
        if (vulnChart) { vulnChart.data.datasets[0].data = [0, 0, 0, 0, 0]; vulnChart.update(); }
        activeModEl.textContent = 'Starting...';
        progressLine.style.transform = 'scaleX(0)';
        if (auto) log('Scan', 'Auto mode: discovering and chaining follow-up scans.', 'info');

        try {
            const response = await fetch('/api/scan/start', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ url, modules: Array.from(selectedModules), auto })
            });
            const data = await response.json();
            if (!response.ok) {
                const errMsg = data.detail || 'Scan rejected by server.';
                log('Error', errMsg, 'error');
                activeModEl.textContent = response.status === 403 ? 'License Required' : 'Error';
                showToast(errMsg, response.status === 403 ? 'Offensive License Required' : 'Error', 'error', 8000);
                return;
            }
            currentScanId = data.scan_id;
            log('Scan', `Started scanning ${url}`, 'success');
        } catch (err) {
            log('Error', 'Failed to start scan.', 'error');
            showToast('Cannot connect to scan engine.', 'Error', 'error');
        } finally {
            startBtn.disabled = false;
            startBtn.innerHTML = '<i class="fa-solid fa-play"></i> Start Scan';
        }
    };

    // ── Findings Renderer ───────────────────────────
    let vulnChart = null;

    function initChart() {
        if (typeof Chart === 'undefined') return;
        const ctx = document.getElementById('vuln-chart')?.getContext('2d');
        if (!ctx) return;
        vulnChart = new Chart(ctx, {
            type: 'doughnut',
            data: {
                labels: ['Critical', 'High', 'Medium', 'Low', 'Info'],
                datasets: [{ data: [0, 0, 0, 0, 0], backgroundColor: ['#f2555a', '#ff8a3d', '#f5c445', '#3fb950', '#3b9eff'], borderColor: '#11151d', borderWidth: 2 }]
            },
            options: {
                responsive: true, maintainAspectRatio: false, cutout: '70%',
                plugins: { legend: { position: 'right', labels: { color: '#96a0b2', font: { size: 11, family: "'IBM Plex Sans', sans-serif" }, usePointStyle: true, pointStyle: 'circle', boxWidth: 8 } } }
            }
        });
    }
    setTimeout(initChart, 500);

    // Firm = corroborated finding; tentative = heuristic match, verify before acting.
    function confidenceBadge(confidence) {
        const c = (confidence || 'firm').toLowerCase();
        if (c === 'tentative') return '<span class="conf-badge conf-tentative" title="Heuristic match, verify manually">tentative</span>';
        return '<span class="conf-badge conf-firm" title="Corroborated finding">firm</span>';
    }

    function renderFindings(results) {
        findingsGrid.innerHTML = '';
        vulnCounter = 0;
        let vulnIndex = 0;
        const sev = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };

        results.forEach(res => {
            (res.vulnerabilities || []).forEach(v => {
                const idx = vulnIndex++;
                vulnCounter++;
                let s = (v.severity || 'info').toLowerCase();
                if (s === 'crit') s = 'critical';
                if (!sev.hasOwnProperty(s)) s = 'info';
                sev[s]++;

                const card = document.createElement('div');
                card.className = `finding-card ${s}`;

                const cvss = v.cvss_score || 0;
                const cvssClass = cvss >= 9 ? 'critical' : cvss >= 7 ? 'high' : cvss >= 4 ? 'medium' : 'low';

                const isChain = res.module === 'ChainAnalyzer';

                card.innerHTML = `
                    <div class="finding-header">
                        <div class="finding-title">${isChain ? '🔗 ' : ''}${escapeHtml(v.title || 'Vulnerability')}</div>
                        <div class="finding-meta">
                            ${cvss > 0 ? `<span class="cvss-badge ${cvssClass}">CVSS ${Number(cvss).toFixed(1)}</span>` : ''}
                            ${confidenceBadge(v.confidence)}
                            <span class="badge badge-${s}">${s}</span>
                        </div>
                    </div>
                    <div class="finding-desc">${escapeHtml(v.description || '')}</div>
                    ${v.cwe_id ? `<div class="finding-cwe"><i class="fa-solid fa-tag"></i> ${escapeHtml(v.cwe_id)}</div>` : ''}
                    ${isChain && v.evidence && Array.isArray(v.evidence) ? `
                        <div style="margin-bottom:10px; font-size:12px;">
                            ${v.evidence.map((step, i) => `<div style="margin:4px 0; padding-left:12px; border-left:2px solid var(--red)"><strong>Step ${i + 1}:</strong> ${escapeHtml(step.step || '')}</div>`).join('')}
                        </div>
                    ` : ''}
                    ${v.remediation ? `<div class="finding-fix"><strong>Fix</strong>${escapeHtml(v.remediation)}</div>` : ''}
                    <button class="btn-ghost poc-btn" data-index="${idx}" style="margin-top:8px">
                        <i class="fa-solid fa-code"></i> PoC
                    </button>
                `;

                card.querySelector('.poc-btn').addEventListener('click', () => showPoCModal(idx));
                findingsGrid.appendChild(card);
            });
        });

        vulnCountEl.textContent = vulnCounter;
        if (vulnChart) {
            vulnChart.data.datasets[0].data = [sev.critical, sev.high, sev.medium, sev.low, sev.info];
            vulnChart.update();
        }
        if (vulnCounter === 0) {
            findingsGrid.innerHTML = '<div class="empty-state" style="padding:40px">No vulnerabilities found.</div>';
        }
    }

    document.getElementById('handoff-btn')?.addEventListener('click', async () => {
        const findings = [];
        for (const res of currentScanResults) {
            for (const vuln of (res.vulnerabilities || [])) {
                const fix = vuln.remediation ? `\n\nFix: ${vuln.remediation}` : '';
                findings.push({
                    title: vuln.title || 'Finding',
                    description: `${vuln.description || ''}${fix}`,
                    severity: (vuln.severity || 'info').toLowerCase(),
                });
            }
        }
        const worth = findings.filter(v => v.severity === 'high' || v.severity === 'critical');
        if (!worth.length) {
            showToast('No high or critical findings to hand off.', 'Blue Team', 'info');
            return;
        }
        try {
            const res = await fetch('/api/v1/blueteam/incidents/from-findings', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ scan_id: currentScanId, min_severity: 'high', findings: worth }),
            });
            if (!res.ok) throw new Error('Handoff failed');
            const data = await res.json();
            showToast(`${data.count} incident(s) opened.`, 'Blue Team', 'success');
        } catch (err) {
            showToast('Could not open incidents.', 'Blue Team', 'error');
        }
    });

    // ── PoC Modal ────────────────────────────────────
    async function showPoCModal(vulnIndex) {
        if (!currentScanId) return;
        try {
            const response = await fetch(`/api/poc/${currentScanId}/${vulnIndex}`);
            if (!response.ok) throw new Error('Failed to generate PoC');
            currentPocData = await response.json();
            const formats = Object.keys(currentPocData.pocs).sort((a, b) => {
                const p = { nuclei: 0, python: 1, curl: 2, burp_request: 3, html: 4 };
                return (p[a] || 9) - (p[b] || 9);
            });
            if (formats.length > 0) showPoCFormat(formats[0]);
            document.querySelectorAll('.poc-tab').forEach(tab => {
                const fmt = tab.dataset.format;
                tab.style.display = currentPocData.pocs[fmt] ? 'block' : 'none';
                tab.classList.toggle('active', fmt === formats[0]);
            });
            pocModal.classList.remove('hidden');
        } catch (err) { log('PoC', err.message, 'error'); }
    }

    function showPoCFormat(format) {
        if (!currentPocData?.pocs[format]) return;
        pocCode.querySelector('code').textContent = currentPocData.pocs[format];
        document.querySelectorAll('.poc-tab').forEach(t => t.classList.toggle('active', t.dataset.format === format));
    }

    document.querySelectorAll('.poc-tab').forEach(t => t.addEventListener('click', () => showPoCFormat(t.dataset.format)));
    document.getElementById('close-poc-modal')?.addEventListener('click', () => pocModal.classList.add('hidden'));
    document.getElementById('copy-poc')?.addEventListener('click', async () => {
        const code = pocCode.querySelector('code').textContent;
        try { await navigator.clipboard.writeText(code); showToast('Copied to clipboard.', 'Success', 'success', 2000); } catch (_) {}
    });
    pocModal?.addEventListener('click', (e) => { if (e.target.classList.contains('modal-backdrop')) pocModal.classList.add('hidden'); });

    // ── AI Reports ──────────────────────────────────
    function handleAIReport(data) {
        if (aiLoading) aiLoading.style.display = 'none';
        if (data.status === 'error') {
            if (aiReportContent) aiReportContent.innerHTML = `<div class="ai-section"><div class="ai-alert ai-alert-critical"><i class="fa-solid fa-circle-xmark ai-alert-icon"></i><div><div class="ai-alert-title">Failed</div><div class="ai-alert-text">${escapeHtml(data.message)}</div></div></div></div>`;
            return;
        }
        if (aiReportContent && data.data) {
            const types = { executive_summary: { icon: 'fa-chart-pie', title: 'Executive Summary' }, technical_report: { icon: 'fa-code', title: 'Technical Analysis' }, risk_narrative: { icon: 'fa-shield-halved', title: 'Risk Assessment' }, remediation_plan: { icon: 'fa-screwdriver-wrench', title: 'Remediation Plan' }, attack_scenarios: { icon: 'fa-crosshairs', title: 'Attack Scenarios' } };
            let html = `<div class="ai-report-header"><div class="ai-report-meta"><div class="ai-report-badge"><i class="fa-solid fa-brain"></i> AI</div><div class="ai-report-badge"><i class="fa-solid fa-clock"></i> ${new Date().toLocaleTimeString()}</div></div><div class="ai-report-actions"><button class="ai-action-btn" id="print-report-btn" type="button"><i class="fa-solid fa-print"></i> Print</button><button class="ai-action-btn" id="copy-report-btn"><i class="fa-solid fa-copy"></i> Copy</button></div></div>`;
            Object.entries(types).forEach(([key, cfg]) => {
                if (data.data[key]) html += `<div class="ai-section"><div class="ai-section-header"><div class="ai-section-icon"><i class="fa-solid ${cfg.icon}"></i></div><span class="ai-section-title">${cfg.title}</span></div><div class="ai-section-body">${formatAIText(data.data[key])}</div></div>`;
            });
            html += `<div class="ai-report-footer"><span>Generated by SENTINEL AI</span><span>${new Date().toLocaleString()}</span></div>`;
            aiReportContent.innerHTML = html;
            document.getElementById('print-report-btn')?.addEventListener('click', () => window.print());
            document.getElementById('copy-report-btn')?.addEventListener('click', async () => {
                try { await navigator.clipboard.writeText(aiReportContent.innerText); showToast('Report copied.', 'Success', 'success', 2000); } catch (_) {}
            });
        }
    }

    function formatAIText(text) {
        if (!text) return '';
        // Escape first: the model may quote target content (titles, banners, payloads).
        let html = escapeHtml(text)
            .replace(/^### (.+)$/gm, '<h4 class="ai-subsection-title">$1</h4>')
            .replace(/^## (.+)$/gm, '<h3 class="ai-subsection-title">$1</h3>')
            .replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>')
            .replace(/\*(.+?)\*/g, '<em>$1</em>')
            .replace(/`([^`]+)`/g, '<code>$1</code>')
            .replace(/\b(CRITICAL)\b/gi, '<span style="color:var(--red);font-weight:700">$1</span>')
            .replace(/\b(HIGH)\b/gi, '<span style="color:var(--orange);font-weight:700">$1</span>')
            .replace(/\b(MEDIUM)\b/gi, '<span style="color:var(--yellow);font-weight:700">$1</span>')
            .replace(/\b(LOW)\b/gi, '<span style="color:var(--green);font-weight:700">$1</span>')
            .replace(/^\d+\.\s+(.+)$/gm, '<li>$1</li>')
            .replace(/^[-•]\s+(.+)$/gm, '<li>$1</li>');
        html = html.replace(/(<li>.*?<\/li>\n?)+/gs, m => `<ul>${m}</ul>`);
        const parts = html.split(/\n\n+/);
        html = parts.map(p => p.trim().startsWith('<') ? p : p.trim() ? `<p>${p.replace(/\n/g, '<br>')}</p>` : '').join('');
        return html.replace(/<p>\s*<\/p>/g, '').replace(/<ul>\s*<\/ul>/g, '');
    }

    async function generateAIReport(reportType) {
        if (!currentScanId) { log('AI', 'No scan results. Run a scan first.', 'error'); return; }
        if (aiReportContainer) aiReportContainer.style.display = 'block';
        if (aiLoading) aiLoading.style.display = 'flex';
        if (aiReportContent) aiReportContent.innerHTML = '';
        try {
            await fetch('/api/ai/generate', {
                method: 'POST', headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ scan_id: currentScanId, report_type: reportType, language: aiLanguage?.value || 'en' })
            });
        } catch (err) {
            if (aiLoading) aiLoading.style.display = 'none';
            if (aiReportContent) { aiReportContent.innerHTML = `<div style="text-align:center;padding:2rem;color:var(--red)"><p>${escapeHtml(err.message)}</p><p style="font-size:11px;color:var(--text-3);margin-top:8px">Set GOOGLE_AI_API_KEY in .env to enable AI reports.</p></div>`; aiReportContainer.style.display = 'block'; }
        }
    }

    document.addEventListener('click', async (e) => {
        const offlineBtn = e.target.closest('.offline-export-btn');
        if (offlineBtn) {
            const fmt = offlineBtn.dataset.format || 'pdf';
            let targetScanId = currentScanId;
            if (!targetScanId) {
                try {
                    const histRes = await fetch('/api/scans/history?limit=1');
                    if (histRes.ok) {
                        const histData = await histRes.json();
                        if (histData.scans && histData.scans.length > 0) {
                            targetScanId = histData.scans[0].scan_id;
                        }
                    }
                } catch (_) {}
            }
            if (!targetScanId) {
                showToast('Run a scan first before exporting an offline report.', 'No Scan Available', 'error');
                return;
            }
            window.location.href = `/api/scans/${encodeURIComponent(targetScanId)}/export?format=${encodeURIComponent(fmt)}`;
            return;
        }

        const aiBtn = e.target.closest('.ai-btn');
        if (!aiBtn) return;
        const type = aiBtn.dataset.type;
        if (!type || !currentScanId) return;
        const orig = aiBtn.innerHTML;
        aiBtn.disabled = true;
        aiBtn.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> Generating...';
        try { await generateAIReport(type); } finally { aiBtn.disabled = false; aiBtn.innerHTML = orig; }
    });

    // ── Scan History ────────────────────────────────
    function archiveScan(scan) {
        scanHistory.unshift(scan);
        if (scanHistory.length > 50) scanHistory.pop();
        localStorage.setItem('sentinel_archives', JSON.stringify(scanHistory));
    }

    async function loadScanHistory() {
        const list = document.getElementById('history-list');
        if (!list) return;
        try {
            const res = await fetch('/api/scans/history?limit=50');
            const data = await res.json();
            if (data.scans?.length > 0) { renderHistoryTable(data.scans); return; }
        } catch (_) {}
        if (scanHistory.length > 0) renderHistoryTable(scanHistory);
        else list.innerHTML = '<tr><td colspan="4" class="empty-state">No scan history yet</td></tr>';
    }

    function renderHistoryTable(scans) {
        const list = document.getElementById('history-list');
        if (!list) return;
        list.innerHTML = '';
        scans.forEach(scan => {
            const tr = document.createElement('tr');
            const count = scan.vulnerability_count || scan.vulns || 0;
            tr.innerHTML = `
                <td style="font-family:var(--mono);font-size:12px">${escapeHtml(scan.url || scan.target || '—')}</td>
                <td>${escapeHtml(scan.timestamp || scan.completed_at || '—')}</td>
                <td><span class="badge badge-${count > 0 ? 'critical' : 'low'}">${escapeHtml(count)}</span></td>
                <td><button class="btn-ghost re-run-btn" data-url="${escapeHtml(scan.url || scan.target || '')}">Re-scan</button></td>
            `;
            tr.querySelector('.re-run-btn').onclick = () => {
                targetUrlInput.value = tr.querySelector('.re-run-btn').dataset.url;
                document.querySelector('[data-target="scan-view"]').click();
            };
            list.appendChild(tr);
        });
    }

    document.getElementById('clear-history')?.addEventListener('click', () => {
        if (!confirm('Clear all scan history?')) return;
        scanHistory = [];
        localStorage.setItem('sentinel_archives', '[]');
        loadScanHistory();
    });

    // ── Payloads Reference & Codec Workbench ────────
    const payloadModal = document.getElementById('payload-modal');
    let currentPayload = null;
    let cachedPayloads = [];
    let activePayloadCategory = 'all';

    function paintPayloadRows(list) {
        const tbody = document.getElementById('payload-table-body');
        if (!tbody) return;
        const q = (document.getElementById('payload-search')?.value || '').trim().toLowerCase();
        const riskF = (document.getElementById('payload-risk-filter')?.value || 'all').toLowerCase();

        const filtered = list.filter(p => {
            const cat = String(p.category || '').toLowerCase();
            // "RCE" groups the command-injection and template vectors; the rest map 1:1.
            const catAliases = { rce: ['command_injection', 'ssti'], lfi: ['lfi'], xss: ['xss'], sqli: ['sqli'] };
            const wanted = catAliases[activePayloadCategory.toLowerCase()] || [activePayloadCategory.toLowerCase()];
            const catOk = activePayloadCategory === 'all' || wanted.includes(cat);
            const riskOk = riskF === 'all' || String(p.risk || '').toLowerCase() === riskF;
            const hay = `${p.id || ''} ${p.name || ''} ${p.category || ''} ${(p.target_parameters || []).join(' ')}`.toLowerCase();
            return catOk && riskOk && (!q || hay.includes(q));
        });

        const el = (id) => document.getElementById(id);
        if (el('pl-kpi-total')) el('pl-kpi-total').textContent = String(cachedPayloads.length);
        if (el('pl-kpi-cats')) el('pl-kpi-cats').textContent = String(new Set(cachedPayloads.map(p => p.category)).size);
        if (el('pl-kpi-high')) el('pl-kpi-high').textContent = String(cachedPayloads.filter(p => ['critical', 'high'].includes(String(p.risk || '').toLowerCase())).length);
        if (el('pl-kpi-shown')) el('pl-kpi-shown').textContent = String(filtered.length);

        tbody.innerHTML = '';
        if (!filtered.length) {
            tbody.innerHTML = '<tr><td colspan="6" class="empty-state">No reference entries match the current filter.</td></tr>';
            return;
        }
        filtered.forEach(p => {
            const tr = document.createElement('tr');
            const riskClass = String(p.risk || 'medium').toLowerCase();
            const params = (p.target_parameters || []).slice(0, 4).join(', ') || '—';
            tr.innerHTML = `
                <td class="mono-text" style="font-size:11px;color:var(--text-3)">${escapeHtml(p.id)}</td>
                <td style="font-weight:500">${escapeHtml(p.name)}</td>
                <td><span class="status-pill">${escapeHtml(p.category || '—')}</span></td>
                <td><span class="badge badge-${riskClass}">${escapeHtml(p.risk || '—')}</span></td>
                <td class="mono-text" style="font-size:11px;color:var(--text-2)">${escapeHtml(params)}</td>
                <td class="row-inline">
                    <button class="pill-btn copy-row-btn" type="button">Copy</button>
                    <button class="pill-btn guide-btn" type="button">Inspect</button>
                    <button class="pill-btn waf-row-btn" type="button">WAF Rule</button>
                </td>
            `;
            tr.querySelector('.copy-row-btn').onclick = () => {
                navigator.clipboard.writeText(p.payload || '');
                showToast(`Copied vector ${p.id}.`, 'Reference', 'success', 2000);
            };
            tr.querySelector('.guide-btn').onclick = () => showPayloadDetails(p.id);
            tr.querySelector('.waf-row-btn').onclick = () => {
                navigateToView('blueteam-view', 'bt-rules');
                generateAndShowRules([{ title: p.name, category: p.category, type: p.category }], 'web-application');
            };
            tbody.appendChild(tr);
        });
    }

    async function renderPayloads(category = 'all') {
        activePayloadCategory = category || 'all';
        const tbody = document.getElementById('payload-table-body');
        if (!tbody) return;
        try {
            if (!cachedPayloads.length) {
                const res = await fetch('/api/payloads');
                cachedPayloads = await res.json();
            }
            paintPayloadRows(cachedPayloads);
        } catch (_) {
            tbody.innerHTML = '<tr><td colspan="6" class="empty-state" style="color:var(--red)">Failed to load reference library.</td></tr>';
        }
    }

    function initPayloadCategories() {
        document.querySelectorAll('.payload-cats .cat-btn').forEach(btn => {
            btn.onclick = (e) => {
                e.preventDefault();
                document.querySelectorAll('.payload-cats .cat-btn').forEach(b => b.classList.remove('active'));
                btn.classList.add('active');
                renderPayloads(btn.dataset.cat);
            };
        });
    }

    document.getElementById('payload-search')?.addEventListener('input', () => paintPayloadRows(cachedPayloads));
    document.getElementById('payload-risk-filter')?.addEventListener('change', () => paintPayloadRows(cachedPayloads));

    document.getElementById('pl-url-suggest-btn')?.addEventListener('click', async () => {
        const urlVal = document.getElementById('pl-url-suggest-input')?.value.trim();
        if (!urlVal) return showToast('Enter a URL with query parameters to match.', 'URL Matcher', 'warning');
        try {
            const res = await fetch(`/api/payloads/suggest?url=${encodeURIComponent(urlVal)}`);
            const data = await res.json();
            activePayloadCategory = 'all';
            paintPayloadRows(data.suggestions || []);
            showToast(`Matched ${data.count || 0} reference entries for URL parameters.`, 'URL Matcher', data.count ? 'info' : 'warning');
        } catch (_) {}
    });

    document.getElementById('pl-url-reset-btn')?.addEventListener('click', () => {
        const inp = document.getElementById('pl-url-suggest-input');
        if (inp) inp.value = '';
        activePayloadCategory = 'all';
        paintPayloadRows(cachedPayloads);
    });

    // Encoding / Decoding Workbench
    document.querySelectorAll('[data-codec]').forEach(btn => {
        btn.addEventListener('click', () => {
            const raw = document.getElementById('codec-input')?.value || '';
            const out = document.getElementById('codec-output');
            if (!out) return;
            try {
                const op = btn.dataset.codec;
                if (op === 'url-enc') out.value = encodeURIComponent(raw);
                else if (op === 'url-dec') out.value = decodeURIComponent(raw);
                else if (op === 'b64-enc') out.value = btoa(unescape(encodeURIComponent(raw)));
                else if (op === 'b64-dec') out.value = decodeURIComponent(escape(atob(raw.trim())));
                else if (op === 'html-enc') out.value = escapeHtml(raw);
                else if (op === 'html-dec') {
                    const div = document.createElement('div');
                    div.innerHTML = raw;
                    out.value = div.textContent || '';
                }
            } catch (err) {
                out.value = `Transform error: ${err.message}`;
            }
        });
    });

    document.getElementById('codec-copy-btn')?.addEventListener('click', () => {
        const val = document.getElementById('codec-output')?.value || '';
        if (val) { navigator.clipboard.writeText(val); showToast('Output copied.', 'Codec', 'success', 2000); }
    });

    async function showPayloadDetails(pid) {
        try {
            const res = await fetch(`/api/payloads/${pid}/guide`);
            if (!res.ok) throw new Error('Not found');
            const data = await res.json();
            currentPayload = data;
            document.getElementById('pm-title').textContent = data.Title;
            document.getElementById('pm-payload').textContent = data.Payload;
            document.getElementById('pm-risk').textContent = (data.Risk || '').toUpperCase();
            document.getElementById('pm-risk').className = `badge badge-${(data.Risk || '').toLowerCase()}`;
            document.getElementById('pm-params').textContent = data['Target Params'];
            document.getElementById('pm-guide').textContent = data['Execution Guide'];
            document.getElementById('pm-evasion').textContent = data['Evasion Tips'];
            payloadModal.classList.remove('hidden');
        } catch (_) { showToast('Payload details not available.', 'Error', 'error'); }
    }

    document.getElementById('close-payload-modal')?.addEventListener('click', () => payloadModal?.classList.add('hidden'));
    document.getElementById('pm-copy-btn')?.addEventListener('click', () => {
        if (currentPayload) { navigator.clipboard.writeText(currentPayload.Payload); showToast('Copied.', 'Success', 'success', 2000); }
    });
    document.getElementById('pm-waf-btn')?.addEventListener('click', () => {
        if (!currentPayload) return;
        payloadModal?.classList.add('hidden');
        navigateToView('blueteam-view', 'bt-rules');
        generateAndShowRules([{ title: currentPayload.Title, description: currentPayload['Execution Guide'] }], 'web-application');
    });
    payloadModal?.addEventListener('click', (e) => { if (e.target.classList.contains('modal-backdrop')) payloadModal.classList.add('hidden'); });

    // ── Templates ───────────────────────────────────
    async function loadTemplates() {
        const grid = document.getElementById('templates-grid');
        if (!grid) return;
        try {
            const res = await fetch('/api/templates');
            const data = await res.json();
            const countEl = document.getElementById('template-count');
            if (countEl) countEl.textContent = `${data.count} templates`;
            grid.innerHTML = '';
            data.templates.forEach(t => {
                const card = document.createElement('div');
                card.className = 'template-card';
                card.innerHTML = `<h4>${t.name}</h4><p>${t.description}</p><div class="template-meta"><span class="template-tag">${t.module_count} modules</span><span class="template-tag">${t.estimated_time}</span><span class="template-tag intensity-${t.intensity}">${t.intensity}</span></div>`;
                card.onclick = () => startTemplateScan(t.id, t.name);
                grid.appendChild(card);
            });
        } catch (_) { grid.innerHTML = '<div class="empty-state">Failed to load templates</div>'; }
    }

    async function startTemplateScan(id, name) {
        let url = document.getElementById('template-target-url')?.value.trim();
        if (!url) return showToast('Enter a target URL first.', 'Warning', 'warning');
        if (!url.startsWith('http')) url = 'https://' + url;
        try {
            await fetch(`/api/scan/start/template/${id}?url=${encodeURIComponent(url)}`, { method: 'POST' });
            log('Template', `Started ${name} scan`, 'success');
            document.querySelector('[data-target="scan-view"]').click();
            resultsSection?.classList.remove('hidden');
        } catch (err) { log('Template', err.message, 'error'); }
    }

    // ── Settings ────────────────────────────────────
    async function loadSettings() {
        try {
            const res = await fetch('/api/settings');
            const s = await res.json();
            const el = (id) => document.getElementById(id);
            if (el('config-timeout')) el('config-timeout').value = s.timeout || 30;
            if (el('config-rate-limit')) el('config-rate-limit').value = s.rate_limit || 10;
            if (el('config-concurrent')) { el('config-concurrent').value = s.concurrent_requests || 10; if (el('concurrent-value')) el('concurrent-value').textContent = s.concurrent_requests || 10; }
            el('ssl-toggle')?.classList.toggle('active', s.ssl_verification);

            try {
                const aiRes = await fetch('/api/ai/status');
                const ai = await aiRes.json();
                const aiEl = el('ai-engine-status');
                if (aiEl) { aiEl.textContent = (ai.available || ai.enabled) ? `Active (${ai.provider || 'Gemini'})` : 'Disabled'; aiEl.style.color = (ai.available || ai.enabled) ? 'var(--green)' : 'var(--text-3)'; }
            } catch (_) { const aiEl = document.getElementById('ai-engine-status'); if (aiEl) { aiEl.textContent = 'Not configured'; aiEl.style.color = 'var(--text-3)'; } }
        } catch (_) {}
    }

    const concurrentSlider = document.getElementById('config-concurrent');
    const concurrentVal = document.getElementById('concurrent-value');
    if (concurrentSlider && concurrentVal) concurrentSlider.oninput = () => { concurrentVal.textContent = concurrentSlider.value; };

    ['ssl-toggle'].forEach(id => {
        const el = document.getElementById(id);
        if (el) el.onclick = () => el.classList.toggle('active');
    });

    document.getElementById('save-config-btn')?.addEventListener('click', async () => {
        const el = (id) => document.getElementById(id);
        try {
            const res = await fetch('/api/settings', {
                method: 'POST', headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    timeout: parseInt(el('config-timeout')?.value) || 30,
                    rate_limit: parseInt(el('config-rate-limit')?.value) || 10,
                    concurrent_requests: parseInt(el('config-concurrent')?.value) || 10,
                    ssl_verification: el('ssl-toggle')?.classList.contains('active')
                })
            });
            if (res.ok) showToast('Settings saved.', 'Success', 'success');
        } catch (_) { showToast('Failed to save settings.', 'Error', 'error'); }
    });

    // ── Blue Team: IOC Checker ─────────────────────
    document.getElementById('ioc-check-btn')?.addEventListener('click', async () => {
        const input = document.getElementById('ioc-input')?.value.trim();
        if (!input) return;
        const resultDiv = document.getElementById('ioc-result');
        const contentDiv = document.getElementById('ioc-result-content');
        resultDiv.style.display = 'block';
        contentDiv.innerHTML = '<div class="loading-placeholder"><i class="fa-solid fa-spinner fa-spin"></i> Checking...</div>';
        try {
            const res = await fetch('/api/v1/blueteam/ioc/check', {
                method: 'POST', headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ indicator: input })
            });
            const data = await res.json();
            contentDiv.innerHTML = renderIOCResult(data);
        } catch (err) { contentDiv.innerHTML = `<div style="color:var(--red)">Check failed: ${escapeHtml(err.message)}</div>`; }
    });

    document.getElementById('ioc-bulk-btn')?.addEventListener('click', async () => {
        const text = document.getElementById('ioc-bulk-input')?.value.trim();
        if (!text) return;
        const indicators = text.split('\n').map(l => l.trim()).filter(Boolean).slice(0, 50);
        const resultsDiv = document.getElementById('ioc-bulk-results');
        resultsDiv.innerHTML = '<div class="loading-placeholder"><i class="fa-solid fa-spinner fa-spin"></i> Checking...</div>';
        try {
            const res = await fetch('/api/v1/blueteam/ioc/check/bulk', {
                method: 'POST', headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(indicators)
            });
            const data = await res.json();
            resultsDiv.innerHTML = data.results.map(r => renderIOCResult(r)).join('');
        } catch (err) { resultsDiv.innerHTML = `<div style="color:var(--red)">Bulk check failed</div>`; }
    });

    function renderIOCResult(data) {
        const verdictColors = { malicious: 'var(--red)', suspicious: 'var(--orange)', low_risk: 'var(--yellow)', clean: 'var(--green)', unknown: 'var(--text-3)' };
        const color = verdictColors[data.verdict] || 'var(--text-3)';
        const tags = (data.tags || []).map(t => `<span class="badge badge-info">${escapeHtml(t)}</span>`).join(' ');
        const sources = (data.sources || []).map(s => {
            const details = Object.entries(s).filter(([k]) => k !== 'source').map(([k, v]) => `<span style="color:var(--text-3)">${escapeHtml(k)}:</span> ${escapeHtml(typeof v === 'object' && v !== null ? JSON.stringify(v) : v)}`).join(' · ');
            return `<div style="font-size:11px;padding:4px 0"><strong>${escapeHtml(s.source || '?')}</strong> — ${details}</div>`;
        }).join('');
        return `
            <div class="finding-card ${data.verdict === 'malicious' ? 'critical' : data.verdict === 'suspicious' ? 'high' : ''}" style="margin-bottom:8px">
                <div class="finding-header">
                    <div class="finding-title" style="font-family:var(--mono);font-size:13px">${escapeHtml(data.indicator)}</div>
                    <div class="finding-meta">
                        <span class="badge" style="background:${color}20;color:${color}">${escapeHtml(data.verdict)}</span>
                        <span style="font-size:11px;color:var(--text-3)">${escapeHtml(data.confidence)}% confidence</span>
                    </div>
                </div>
                ${tags ? `<div style="margin:6px 0;display:flex;gap:4px;flex-wrap:wrap">${tags}</div>` : ''}
                ${sources ? `<div style="margin-top:6px">${sources}</div>` : ''}
            </div>
        `;
    }

    // ── Blue Team: Hardening Analyzer ────────────────
    document.getElementById('hardening-btn')?.addEventListener('click', async () => {
        const url = document.getElementById('hardening-url')?.value.trim();
        if (!url) return;
        const resultDiv = document.getElementById('hardening-result');
        const scoreDiv = document.getElementById('hardening-score');
        const checksDiv = document.getElementById('hardening-checks');
        resultDiv.style.display = 'block';
        scoreDiv.innerHTML = '<div class="loading-placeholder"><i class="fa-solid fa-spinner fa-spin"></i> Analyzing...</div>';
        checksDiv.innerHTML = '';
        try {
            const res = await fetch('/api/v1/blueteam/hardening/analyze', {
                method: 'POST', headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ url })
            });
            const data = await res.json();
            const gradeColor = data.score >= 75 ? 'var(--green)' : data.score >= 50 ? 'var(--yellow)' : 'var(--red)';
            scoreDiv.innerHTML = `
                <div class="stat-card"><div class="stat-label">Score</div><div class="stat-value" style="color:${gradeColor}">${escapeHtml(data.score)}/100</div></div>
                <div class="stat-card"><div class="stat-label">Grade</div><div class="stat-value" style="color:${gradeColor}">${escapeHtml(data.grade)}</div></div>
                <div class="stat-card"><div class="stat-label">Checks</div><div class="stat-value">${data.checks.length}</div><div class="stat-sub" style="font-size:11px">Pass: ${data.summary.pass} · Warn: ${data.summary.warn} · Fail: ${data.summary.fail}</div></div>
            `;
            const categories = {};
            data.checks.forEach(c => { (categories[c.category] = categories[c.category] || []).push(c); });
            let html = '';
            for (const [cat, checks] of Object.entries(categories)) {
                html += `<div style="margin-bottom:16px"><h3 style="font-size:13px;text-transform:capitalize;margin-bottom:8px;color:var(--text-2)">${escapeHtml(cat)}</h3>`;
                checks.forEach(c => {
                    const icon = c.status === 'pass' ? '✓' : c.status === 'warn' ? '⚠' : c.status === 'fail' ? '✗' : '?';
                    const color = c.status === 'pass' ? 'var(--green)' : c.status === 'warn' ? 'var(--yellow)' : c.status === 'fail' ? 'var(--red)' : 'var(--text-3)';
                    html += `
                        <div style="display:flex;gap:10px;padding:8px 0;border-bottom:1px solid var(--border);font-size:12px">
                            <span style="color:${color};font-weight:700;width:20px;flex-shrink:0">${icon}</span>
                            <div style="flex:1">
                                <div style="font-weight:500">${escapeHtml(c.name)}</div>
                                ${c.current_value ? `<div style="color:var(--text-3);font-family:var(--mono);font-size:11px;margin-top:2px">${escapeHtml(c.current_value)}</div>` : ''}
                                ${c.remediation ? `<div style="color:var(--text-2);margin-top:4px">${escapeHtml(c.remediation)}</div>` : ''}
                            </div>
                            <span class="badge badge-${escapeHtml(c.severity)}" style="height:fit-content">${escapeHtml(c.severity)}</span>
                        </div>
                    `;
                });
                html += '</div>';
            }
            checksDiv.innerHTML = html;
        } catch (err) { scoreDiv.innerHTML = `<div style="color:var(--red)">Analysis failed: ${escapeHtml(err.message)}</div>`; checksDiv.innerHTML = ''; }
    });

    // ── Blue Team: Incident Tracker ─────────────────
    const incidentModal = document.getElementById('incident-modal');
    document.getElementById('incident-create-btn')?.addEventListener('click', () => incidentModal?.classList.remove('hidden'));
    document.getElementById('close-incident-modal')?.addEventListener('click', () => incidentModal?.classList.add('hidden'));
    incidentModal?.addEventListener('click', (e) => { if (e.target.classList.contains('modal-backdrop')) incidentModal.classList.add('hidden'); });

    document.getElementById('inc-submit')?.addEventListener('click', async () => {
        const title = document.getElementById('inc-title')?.value.trim();
        if (!title) return showToast('Title is required.', 'Error', 'error');
        try {
            await fetch('/api/v1/blueteam/incidents', {
                method: 'POST', headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    title,
                    description: document.getElementById('inc-desc')?.value || '',
                    severity: document.getElementById('inc-severity')?.value || 'medium',
                    category: document.getElementById('inc-category')?.value || 'vulnerability',
                    tags: (document.getElementById('inc-tags')?.value || '').split(',').map(t => t.trim()).filter(Boolean),
                })
            });
            incidentModal?.classList.add('hidden');
            showToast('Incident created.', 'Success', 'success');
            loadIncidents();
        } catch (_) { showToast('Failed to create incident.', 'Error', 'error'); }
    });

    async function loadIncidents() {
        const listDiv = document.getElementById('incident-list');
        const statsDiv = document.getElementById('incident-stats');
        if (!listDiv) return;
        try {
            const [incRes, statsRes] = await Promise.all([
                fetch('/api/v1/blueteam/incidents'),
                fetch('/api/v1/blueteam/incidents/stats')
            ]);
            const incData = await incRes.json();
            const stats = await statsRes.json();

            if (statsDiv) {
                statsDiv.innerHTML = `
                    <div style="display:flex;gap:16px;font-size:12px">
                        <span><strong>${escapeHtml(stats.total)}</strong> total</span>
                        <span style="color:var(--red)"><strong>${escapeHtml(stats.open_count)}</strong> open</span>
                        ${Object.entries(stats.by_severity || {}).map(([k, v]) => `<span>${escapeHtml(k)}: <strong>${escapeHtml(v)}</strong></span>`).join('')}
                    </div>
                `;
            }

            if (!incData.incidents?.length) {
                listDiv.innerHTML = '<div class="empty-state">No incidents yet.</div>';
                return;
            }

            listDiv.innerHTML = incData.incidents.map(inc => {
                const sevColor = { critical: 'var(--red)', high: 'var(--orange)', medium: 'var(--yellow)', low: 'var(--green)' }[inc.severity] || 'var(--text-3)';
                const statusMap = { open: 'Open', investigating: 'Investigating', contained: 'Contained', resolved: 'Resolved', closed: 'Closed' };
                return `
                    <div class="finding-card ${escapeHtml(inc.severity)}" style="margin-bottom:8px">
                        <div class="finding-header">
                            <div class="finding-title">${escapeHtml(inc.title)}</div>
                            <div class="finding-meta">
                                <span class="badge badge-${escapeHtml(inc.severity)}">${escapeHtml(inc.severity)}</span>
                                <span class="badge" style="background:var(--bg-3)">${escapeHtml(statusMap[inc.status] || inc.status)}</span>
                            </div>
                        </div>
                        ${inc.description ? `<div class="finding-desc">${escapeHtml(inc.description)}</div>` : ''}
                        <div style="display:flex;gap:6px;margin-top:8px">
                            ${inc.status === 'open' ? incidentButton(inc.id, 'investigating', 'Investigate') : ''}
                            ${inc.status === 'investigating' ? incidentButton(inc.id, 'contained', 'Contain') + incidentButton(inc.id, 'resolved', 'Resolve') : ''}
                            ${inc.status === 'contained' ? incidentButton(inc.id, 'resolved', 'Resolve') : ''}
                            ${inc.status === 'resolved' ? incidentButton(inc.id, 'closed', 'Close') : ''}
                        </div>
                        ${inc.timeline?.length > 1 ? `<details style="margin-top:8px"><summary style="font-size:11px;color:var(--text-3);cursor:pointer">Timeline (${inc.timeline.length} events)</summary><div style="margin-top:6px;font-size:11px">${inc.timeline.map(e => `<div style="padding:4px 0;border-left:2px solid var(--border);padding-left:8px;margin:4px 0"><span style="color:var(--text-3)">${escapeHtml(new Date(e.timestamp).toLocaleString())}</span> · <strong>${escapeHtml(e.action)}</strong> ${escapeHtml(e.detail)}</div>`).join('')}</div></details>` : ''}
                    </div>
                `;
            }).join('');
        } catch (_) { listDiv.innerHTML = '<div class="empty-state" style="color:var(--red)">Failed to load incidents</div>'; }
    }

    function incidentButton(id, status, label) {
        return `<button class="btn-ghost" type="button" data-incident-id="${escapeHtml(id)}" data-incident-status="${escapeHtml(status)}">${escapeHtml(label)}</button>`;
    }

    // Event delegation instead of inline onclick: the CSP forbids inline handlers.
    document.getElementById('incident-list')?.addEventListener('click', (e) => {
        const btn = e.target.closest('[data-incident-id]');
        if (btn) window.updateIncidentStatus(btn.dataset.incidentId, btn.dataset.incidentStatus);
    });

    window.updateIncidentStatus = async (id, newStatus) => {
        try {
            await fetch(`/api/v1/blueteam/incidents/${encodeURIComponent(id)}/status`, {
                method: 'PATCH', headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ status: newStatus })
            });
            loadIncidents();
        } catch (_) { showToast('Failed to update status.', 'Error', 'error'); }
    };

    // ── Offensive License Management ────────────────
    async function loadLicenseStatus() {
        try {
            const res = await fetch('/api/license/status');
            const st = await res.json();
            const headerBadge = document.getElementById('license-header-badge');
            const statusBadge = document.getElementById('license-status-badge');
            const details = document.getElementById('license-details');

            if (st.licensed) {
                const label = `Offensive Licensed · ${st.holder_name || 'Authorized'}`;
                if (headerBadge) { headerBadge.textContent = label; headerBadge.style.color = 'var(--green)'; }
                if (statusBadge) { statusBadge.textContent = `ACTIVE (${st.days_remaining}d left)`; statusBadge.style.color = 'var(--green)'; }
                if (details) {
                    const scope = st.allowed_domains?.length ? st.allowed_domains.join(', ') : 'Any authorized engagement scope';
                    details.innerHTML = `<strong>Licensed to:</strong> ${escapeHtml(st.holder_name)} (${escapeHtml(st.holder_email)}) · <strong>Org:</strong> ${escapeHtml(st.organization)} · <strong>ID:</strong> <code>${escapeHtml(st.license_id)}</code> · <strong>Scope:</strong> ${escapeHtml(scope)}`;
                }
            } else {
                if (headerBadge) { headerBadge.textContent = 'Defensive Mode (Offensive Locked)'; headerBadge.style.color = 'var(--yellow)'; }
                if (statusBadge) { statusBadge.textContent = 'DEFENSIVE ONLY'; statusBadge.style.color = 'var(--yellow)'; }
                if (details) {
                    details.innerHTML = `${escapeHtml(st.reason || 'No active offensive license.')} Defensive &amp; Blue Team modules remain fully available.`;
                }
            }
        } catch (_) {}
    }

    document.getElementById('activate-license-btn')?.addEventListener('click', async () => {
        const input = document.getElementById('license-token-input');
        const token = input?.value.trim();
        if (!token) return showToast('Paste a SENTINEL-LIC-V1 license token first.', 'License', 'warning');
        try {
            const res = await fetch('/api/license/activate', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ token })
            });
            const data = await res.json();
            if (!res.ok) {
                showToast(data.detail || 'License activation failed.', 'License Error', 'error', 7000);
                return;
            }
            if (input) input.value = '';
            showToast(`Offensive license activated for ${data.license?.holder_name || 'authorized user'}.`, 'License Active', 'success');
            selectedModules.clear();
            await loadLicenseStatus();
            await initializeMatrix();
        } catch (_) {
            showToast('Failed to contact license endpoint.', 'Error', 'error');
        }
    });

    document.getElementById('deactivate-license-btn')?.addEventListener('click', async () => {
        try {
            await fetch('/api/license/deactivate', { method: 'POST' });
            showToast('Offensive license deactivated. Returned to defensive-only mode.', 'License', 'info');
            selectedModules.clear();
            await loadLicenseStatus();
            await initializeMatrix();
        } catch (_) {}
    });

    // ── Blue Team SAST / IaC Code Audit ─────────────
    document.getElementById('sast-run-btn')?.addEventListener('click', async () => {
        const pathInput = document.getElementById('sast-path');
        const outDiv = document.getElementById('sast-results');
        const targetPath = pathInput?.value.trim();
        if (!targetPath) return showToast('Enter a local project directory path to audit.', 'SAST Audit', 'warning');
        if (outDiv) {
            outDiv.style.display = 'block';
            outDiv.innerHTML = '<div class="empty-state"><i class="fa-solid fa-spinner fa-spin"></i> Running AST taint, secrets &amp; IaC audit...</div>';
        }
        try {
            const res = await fetch('/api/v1/blueteam/sast/analyze', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ path: targetPath, run_external_tools: true })
            });
            const data = await res.json();
            if (!res.ok) {
                if (outDiv) outDiv.innerHTML = `<div class="empty-state" style="color:var(--red)">${escapeHtml(data.detail || 'Audit failed')}</div>`;
                return;
            }
            const counts = data.severity_counts || {};
            const findingsHtml = (data.findings || []).slice(0, 50).map(f => `
                <div class="finding-card ${escapeHtml(f.severity)}" style="margin-bottom:8px">
                    <div class="finding-header">
                        <div class="finding-title">${escapeHtml(f.title)}</div>
                        <div class="finding-meta">
                            <span class="badge badge-${escapeHtml(f.severity)}">${escapeHtml(f.severity)}</span>
                            <span class="badge" style="background:var(--bg-3)">${escapeHtml(f.cwe_id)}</span>
                            <span class="badge" style="background:var(--bg-3)">${escapeHtml(f.tool)}</span>
                        </div>
                    </div>
                    <div class="finding-desc">${escapeHtml(f.file_path)}:${f.line} — ${escapeHtml(f.description)}</div>
                </div>
            `).join('') || '<div class="empty-state" style="color:var(--green)">No static vulnerabilities found.</div>';

            if (outDiv) {
                outDiv.innerHTML = `
                    <div style="font-size:12px;color:var(--text-2);margin-bottom:10px">
                        <strong>Total:</strong> ${data.total_findings} ·
                        Critical: ${counts.critical || 0} · High: ${counts.high || 0} · Medium: ${counts.medium || 0} · Low: ${counts.low || 0} ·
                        <strong>Tools:</strong> ${escapeHtml((data.tools_executed || []).join(', '))}
                    </div>
                    ${findingsHtml}
                `;
            }
        } catch (_) {
            if (outDiv) outDiv.innerHTML = '<div class="empty-state" style="color:var(--red)">Failed to run SAST audit.</div>';
        }
    });

    // ── Blue Team Access Log Threat Analyzer ────────
    document.getElementById('log-analyze-btn')?.addEventListener('click', async () => {
        const input = document.getElementById('log-analyze-input');
        const outDiv = document.getElementById('log-analyze-results');
        const logText = input?.value.trim();
        if (!logText) return showToast('Paste web server access logs to analyze.', 'Log Analyzer', 'warning');
        if (outDiv) {
            outDiv.style.display = 'block';
            outDiv.innerHTML = '<div class="empty-state"><i class="fa-solid fa-spinner fa-spin"></i> Analyzing logs...</div>';
        }
        try {
            const res = await fetch('/api/v1/blueteam/logs/analyze', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ log_text: logText, create_incidents: true })
            });
            const data = await res.json();
            if (!res.ok) {
                if (outDiv) outDiv.innerHTML = `<div class="empty-state" style="color:var(--red)">${escapeHtml(data.detail || 'Log analysis failed')}</div>`;
                return;
            }
            const alertsHtml = (data.alerts || []).map(a => `
                <div class="finding-card ${escapeHtml(a.severity)}" style="margin-bottom:8px">
                    <div class="finding-header">
                        <div class="finding-title">${escapeHtml(a.title)}</div>
                        <div class="finding-meta">
                            <span class="badge badge-${escapeHtml(a.severity)}">${escapeHtml(a.severity)}</span>
                            <span class="badge" style="background:var(--bg-3)">${escapeHtml(a.mitre_id)}</span>
                            <span class="badge" style="background:var(--bg-3)">${a.count}x</span>
                        </div>
                    </div>
                    <div class="finding-desc">${escapeHtml(a.recommendation)}</div>
                </div>
            `).join('') || '<div class="empty-state" style="color:var(--green)">No attack signatures or brute-force bursts detected.</div>';

            const blockBlock = data.mitigation_commands?.ufw_block
                ? `<details style="margin-top:8px"><summary style="font-size:12px;cursor:pointer;color:var(--accent)">Firewall / Nginx Mitigation Commands</summary><pre style="margin-top:6px;padding:10px;background:var(--bg-1);border-radius:6px;font-size:11px;overflow:auto">${escapeHtml(data.mitigation_commands.ufw_block + '\n\n# Nginx:\n' + data.mitigation_commands.nginx_deny)}</pre></details>`
                : '';

            if (outDiv) {
                outDiv.innerHTML = `
                    <div style="font-size:12px;color:var(--text-2);margin-bottom:10px">
                        <strong>Parsed:</strong> ${data.lines_parsed} lines · <strong>Unique IPs:</strong> ${data.unique_ips} ·
                        <strong>Alerts:</strong> ${data.alert_count} · <strong>Incidents Opened:</strong> ${data.incidents_opened || 0}
                    </div>
                    ${alertsHtml}
                    ${blockBlock}
                `;
            }
            if (data.incidents_opened > 0) loadIncidents();
        } catch (_) {
            if (outDiv) outDiv.innerHTML = '<div class="empty-state" style="color:var(--red)">Failed to analyze logs.</div>';
        }
    });

    // ── Blue Team Sub-Tabs ──────────────────────────
    function switchBlueTeamSubtab(subtabId) {
        document.querySelectorAll('.subtab-btn').forEach(b => b.classList.toggle('active', b.dataset.subtab === subtabId));
        document.querySelectorAll('.subtab-panel').forEach(p => p.classList.toggle('active', p.id === subtabId));
        if (subtabId === 'bt-vault') loadEvidenceVault();
        if (subtabId === 'bt-incidents') loadIncidents();
    }
    document.querySelectorAll('.subtab-btn').forEach(btn => {
        btn.addEventListener('click', () => switchBlueTeamSubtab(btn.dataset.subtab));
    });

    // ── SOC Overview Loader ─────────────────────────
    async function loadOverview() {
        try {
            const [histRes, incRes, evRes, licRes] = await Promise.all([
                fetch('/api/scans/history?limit=10').then(r => r.json()).catch(() => ({ scans: [] })),
                fetch('/api/v1/blueteam/incidents/stats').then(r => r.json()).catch(() => ({})),
                fetch('/api/v1/blueteam/evidence').then(r => r.json()).catch(() => ({ total: 0 })),
                fetch('/api/license/status').then(r => r.json()).catch(() => ({ licensed: false })),
            ]);
            const scans = histRes.scans || [];
            const kpiScans = document.getElementById('kpi-scans');
            if (kpiScans) kpiScans.textContent = String(scans.length);
            const kpiInc = document.getElementById('kpi-incidents');
            if (kpiInc) kpiInc.textContent = String(incRes.open ?? incRes.total ?? 0);
            const kpiEv = document.getElementById('kpi-evidence');
            if (kpiEv) kpiEv.textContent = String(evRes.total ?? 0);
            const kpiLic = document.getElementById('kpi-license');
            const kpiLicSub = document.getElementById('kpi-license-sub');
            if (kpiLic) {
                kpiLic.textContent = licRes.licensed ? String(licRes.tier || 'OFFENSIVE').toUpperCase() : 'DEFENSIVE';
                kpiLic.style.color = licRes.licensed ? 'var(--green)' : 'var(--yellow)';
            }
            if (kpiLicSub) {
                kpiLicSub.textContent = licRes.licensed ? `${licRes.holder_name || 'Authorized'} · ${licRes.days_remaining}d left` : 'Offensive modules locked';
            }

            const tbody = document.getElementById('overview-recent-scans');
            if (tbody) {
                if (!scans.length) {
                    tbody.innerHTML = '<tr><td colspan="5" class="empty-state">No assessments recorded yet.</td></tr>';
                } else {
                    tbody.innerHTML = scans.slice(0, 8).map(s => `
                        <tr>
                            <td class="mono-text">${escapeHtml(s.scan_id || '')}</td>
                            <td class="mono-text">${escapeHtml(s.url || '')}</td>
                            <td><span class="badge">${s.vulnerability_count ?? 0}</span></td>
                            <td class="mono-text">${escapeHtml(String(s.completed_at || s.saved_at || '').slice(0, 19).replace('T', ' '))}</td>
                            <td class="row-inline">
                                <a class="pill-btn" href="/api/scans/${encodeURIComponent(s.scan_id)}/export?format=pdf">PDF</a>
                                <a class="pill-btn" href="/api/scans/${encodeURIComponent(s.scan_id)}/export?format=md">MD</a>
                                <a class="pill-btn" href="/api/scans/${encodeURIComponent(s.scan_id)}/export?format=txt">TXT</a>
                                <a class="pill-btn" href="/api/scans/${encodeURIComponent(s.scan_id)}/export?format=json">JSON</a>
                                <a class="pill-btn" href="/api/scans/${encodeURIComponent(s.scan_id)}/export?format=sarif">SARIF</a>
                                <a class="pill-btn" href="/api/scans/${encodeURIComponent(s.scan_id)}/export?format=html">HTML</a>
                            </td>
                        </tr>
                    `).join('');
                }
            }
        } catch (_) {}
    }

    // ── SIEM / WAF / Nginx Rule Generator ───────────
    async function generateAndShowRules(findings, target = '') {
        try {
            const res = await fetch('/api/v1/blueteam/rules/generate', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ findings, target })
            });
            const data = await res.json();
            const out = document.getElementById('bt-rules-output');
            if (out) out.classList.remove('hidden');
            const sigmaEl = document.getElementById('rules-sigma-out');
            const modsecEl = document.getElementById('rules-modsec-out');
            const nginxEl = document.getElementById('rules-nginx-out');
            if (sigmaEl) sigmaEl.textContent = (data.sigma_rules || []).map(r => r.yaml).join('\n---\n') || '# No category-specific Sigma rules generated.';
            if (modsecEl) modsecEl.textContent = data.modsecurity_rules || '# No category-specific ModSecurity rules generated.';
            if (nginxEl) nginxEl.textContent = data.nginx_hardening || '';
        } catch (_) {
            showToast('Failed to generate defensive rules.', 'Error', 'error');
        }
    }

    document.getElementById('bt-rules-gen-btn')?.addEventListener('click', () => {
        const selected = Array.from(document.querySelectorAll('.rule-cat-cb:checked')).map(cb => ({ cwe_id: cb.value, title: cb.value }));
        generateAndShowRules(selected, 'web-application');
    });

    document.getElementById('gen-rules-from-scan-btn')?.addEventListener('click', () => {
        const flat = [];
        (currentScanResults || []).forEach(r => (r.vulnerabilities || []).forEach(v => flat.push(v)));
        navigateToView('blueteam-view', 'bt-rules');
        generateAndShowRules(flat, targetUrlInput?.value || '');
    });

    // ── False-Positive Critic on Scan Findings ──────
    document.getElementById('run-critic-btn')?.addEventListener('click', async () => {
        const flat = [];
        (currentScanResults || []).forEach(r => (r.vulnerabilities || []).forEach(v => flat.push({ ...v, module: r.module })));
        if (!flat.length) return showToast('No findings to evaluate yet.', 'Critic', 'info');
        try {
            const res = await fetch('/api/v1/blueteam/findings/critic', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ findings: flat })
            });
            const data = await res.json();
            const banner = document.getElementById('critic-banner');
            if (banner) {
                banner.classList.remove('hidden');
                banner.innerHTML = `<div class="row-inline" style="font-size:12px">
                    <strong>Critic Review:</strong>
                    <span class="status-pill ok">Confirmed: ${data.confirmed_high_confidence}</span>
                    <span class="status-pill warn">Needs Review: ${data.needs_human_verification}</span>
                    <span class="status-pill danger">Likely FP: ${data.likely_false_positive}</span>
                    <span class="status-pill">Duplicates Removed: ${data.duplicates_removed}</span>
                </div>`;
            }
        } catch (_) { showToast('Critic review failed.', 'Error', 'error'); }
    });

    // ── Evidence Vault ──────────────────────────────
    async function loadEvidenceVault() {
        const listDiv = document.getElementById('vault-list');
        if (!listDiv) return;
        try {
            const res = await fetch('/api/v1/blueteam/evidence');
            const data = await res.json();
            const items = data.evidence || [];
            if (!items.length) {
                listDiv.innerHTML = '<div class="empty-state">No evidence stored in vault yet.</div>';
                return;
            }
            listDiv.innerHTML = items.map(ev => `
                <div class="finding-card info" style="margin-bottom:8px">
                    <div class="finding-header">
                        <div class="finding-title mono-text">${escapeHtml(ev.id)} · ${escapeHtml(ev.source)}</div>
                        <div class="row-inline">
                            <span class="status-pill">Redacted: ${escapeHtml(ev.redacted_count)}</span>
                            <button class="pill-btn" type="button" data-evidence-id="${escapeHtml(ev.id)}">Verify SHA-256</button>
                        </div>
                    </div>
                    <div class="finding-desc mono-text">SHA-256: ${escapeHtml(ev.sha256)}</div>
                </div>
            `).join('');
        } catch (_) {}
    }

    document.getElementById('vault-list')?.addEventListener('click', (e) => {
        const btn = e.target.closest('[data-evidence-id]');
        if (btn) window.verifyEvidenceItem(btn.dataset.evidenceId);
    });

    window.verifyEvidenceItem = async (id) => {
        try {
            const res = await fetch(`/api/v1/blueteam/evidence/${encodeURIComponent(id)}/verify`);
            const data = await res.json();
            showToast(data.reason || (data.valid ? 'SHA-256 integrity verified.' : 'Integrity check failed!'), 'Evidence Vault', data.valid ? 'success' : 'error');
        } catch (_) { showToast('Verification error.', 'Error', 'error'); }
    };

    document.getElementById('vault-refresh-btn')?.addEventListener('click', loadEvidenceVault);
    document.getElementById('vault-store-btn')?.addEventListener('click', async () => {
        const src = document.getElementById('vault-source-input')?.value.trim() || 'manual_analyst';
        const content = document.getElementById('vault-content-input')?.value.trim();
        if (!content) return showToast('Enter evidence text to store.', 'Evidence Vault', 'warning');
        try {
            const res = await fetch('/api/v1/blueteam/evidence/store', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ source: src, content, kind: 'analyst_artifact' })
            });
            if (res.ok) {
                document.getElementById('vault-content-input').value = '';
                showToast('Evidence stored with SHA-256 digest & secret redaction.', 'Evidence Vault', 'success');
                loadEvidenceVault();
            }
        } catch (_) {}
    });

    // ── History Scan Diff Comparator ────────────────
    async function populateDiffSelectors() {
        try {
            const res = await fetch('/api/scans/history?limit=50');
            const data = await res.json();
            const scans = data.scans || [];
            const opts = '<option value="">Select scan...</option>' + scans.map(s =>
                `<option value="${escapeHtml(s.scan_id)}">${escapeHtml(s.scan_id)} — ${escapeHtml(s.url)} (${s.vulnerability_count ?? 0} findings)</option>`
            ).join('');
            const bSel = document.getElementById('diff-baseline');
            const cSel = document.getElementById('diff-current');
            if (bSel) bSel.innerHTML = opts;
            if (cSel) cSel.innerHTML = opts;
        } catch (_) {}
    }

    document.getElementById('run-diff-btn')?.addEventListener('click', async () => {
        const a = document.getElementById('diff-baseline')?.value;
        const b = document.getElementById('diff-current')?.value;
        const out = document.getElementById('diff-output');
        if (!a || !b) return showToast('Select both a baseline scan and a current scan.', 'Scan Diff', 'warning');
        try {
            const res = await fetch(`/api/scans/diff/${encodeURIComponent(a)}/${encodeURIComponent(b)}`);
            const d = await res.json();
            if (!res.ok) return showToast(d.detail || 'Diff failed.', 'Error', 'error');
            if (out) {
                out.classList.remove('hidden');
                const trendClass = d.trend === 'improved' ? 'ok' : (d.trend === 'regressed' ? 'danger' : '');
                out.innerHTML = `
                    <div class="row-inline mb-12">
                        <span class="status-pill ${trendClass}">Trend: ${escapeHtml(d.trend.toUpperCase())}</span>
                        <span class="status-pill">Risk Delta: ${d.risk_delta > 0 ? '+' : ''}${d.risk_delta}</span>
                    </div>
                    <div class="diff-summary">
                        <div class="diff-box new"><div class="kpi-label">New Findings</div><div class="kpi-num">${d.summary.new_count}</div></div>
                        <div class="diff-box resolved"><div class="kpi-label">Resolved</div><div class="kpi-num">${d.summary.resolved_count}</div></div>
                        <div class="diff-box persistent"><div class="kpi-label">Persistent</div><div class="kpi-num">${d.summary.persistent_count}</div></div>
                    </div>`;
            }
        } catch (_) { showToast('Failed to compare scans.', 'Error', 'error'); }
    });

    // ── ⌘K / Ctrl+K Quick Command Palette ───────────
    const CMD_ITEMS = [
        { label: 'Overview (SOC Command)', hint: 'View', action: () => navigateToView('overview-view') },
        { label: 'Assessment Scanner', hint: 'View', action: () => navigateToView('scan-view') },
        { label: 'Autonomous Corporate Playbooks', hint: 'View', action: () => navigateToView('playbooks-view') },
        { label: 'Scan Templates', hint: 'View', action: () => navigateToView('templates-view') },
        { label: 'Scan History & Regression Diff', hint: 'View', action: () => navigateToView('history-view') },
        { label: 'Blue Team — Hardening Analyzer', hint: 'Defense', action: () => navigateToView('blueteam-view', 'bt-hardening') },
        { label: 'Blue Team — SAST, Secrets & IaC Audit', hint: 'Defense', action: () => navigateToView('blueteam-view', 'bt-sast') },
        { label: 'Blue Team — Access Log Threat Analyzer', hint: 'Defense', action: () => navigateToView('blueteam-view', 'bt-logs') },
        { label: 'Blue Team — SIEM / WAF Rule Generator', hint: 'Defense', action: () => navigateToView('blueteam-view', 'bt-rules') },
        { label: 'Blue Team — SHA-256 Evidence Vault', hint: 'Defense', action: () => navigateToView('blueteam-view', 'bt-vault') },
        { label: 'Blue Team — Incident Tracker', hint: 'Defense', action: () => navigateToView('blueteam-view', 'bt-incidents') },
        { label: 'Settings & Offensive Licensing', hint: 'System', action: () => navigateToView('settings-view') },
        { label: 'Engagements', hint: 'View', action: () => navigateToView('engagements-view') },
        { label: 'MITRE ATT&CK Matrix', hint: 'View', action: () => navigateToView('mitre-view') },
    ];

    const cmdModal = document.getElementById('cmd-palette-modal');
    const cmdInput = document.getElementById('cmd-palette-input');
    const cmdList = document.getElementById('cmd-palette-list');

    function renderCmdList(filter = '') {
        if (!cmdList) return;
        const q = filter.trim().toLowerCase();
        const items = CMD_ITEMS.filter(i => !q || i.label.toLowerCase().includes(q) || i.hint.toLowerCase().includes(q));
        cmdList.innerHTML = '';
        items.forEach(item => {
            const btn = document.createElement('button');
            btn.className = 'cmd-item';
            btn.type = 'button';
            btn.innerHTML = `<span>${escapeHtml(item.label)}</span><span>${escapeHtml(item.hint)}</span>`;
            btn.onclick = () => { cmdModal?.classList.add('hidden'); item.action(); };
            cmdList.appendChild(btn);
        });
    }

    function openCmdPalette() {
        cmdModal?.classList.remove('hidden');
        if (cmdInput) { cmdInput.value = ''; cmdInput.focus(); }
        renderCmdList('');
    }

    document.getElementById('cmd-palette-open')?.addEventListener('click', openCmdPalette);
    document.getElementById('close-cmd-palette')?.addEventListener('click', () => cmdModal?.classList.add('hidden'));
    cmdInput?.addEventListener('input', () => renderCmdList(cmdInput.value));
    document.addEventListener('keydown', (e) => {
        if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
            e.preventDefault();
            openCmdPalette();
        } else if (e.key === 'Escape' && cmdModal && !cmdModal.classList.contains('hidden')) {
            cmdModal.classList.add('hidden');
        }
    });

    // ── 2026 Threat Intel (KEV), OWASP 2025/2026 & Tool Matrix ──
    let cachedOwaspData = null;

    function renderKevList(container, items) {
        if (!container) return;
        if (!items || !items.length) {
            container.innerHTML = '<div class="empty-state">No matching KEV advisories found.</div>';
            return;
        }
        container.innerHTML = items.slice(0, 12).map(a => `
            <div class="kev-row">
                <div class="kev-head">
                    <span class="kev-cve">${escapeHtml(a.cve_id || '')} <span style="font-weight:400;color:var(--text-2);font-family:var(--font)">${escapeHtml(a.product || '')}</span></span>
                    <span class="kev-vendor">${escapeHtml(a.vendor || '')}${a.year ? ' (' + a.year + ')' : ''}</span>
                </div>
                <div class="kev-summary">${escapeHtml(a.summary || '')}</div>
                ${a.remediation ? `<div class="kev-fix"><strong>Remediation:</strong> ${escapeHtml(a.remediation)}</div>` : ''}
            </div>
        `).join('');
    }

    async function loadKevIntel(live = false) {
        try {
            const res = await fetch(`/api/v1/blueteam/kev/advisories?live=${live ? 'true' : 'false'}&limit=15`);
            const data = await res.json();
            const combined = [...(data.baseline_2025_2026 || []), ...(data.live_cisa_kev || [])];
            renderKevList(document.getElementById('ov-kev-list'), combined);
            renderKevList(document.getElementById('bt-kev-results'), combined);
            if (live) showToast(`Synced ${data.live_cisa_kev?.length || 0} live CISA KEV advisories.`, 'CISA KEV', 'success');
        } catch (_) {}
    }

    async function runKevStackMatch(rawInput, targetEl) {
        const techs = (rawInput || '').split(',').map(s => s.trim()).filter(Boolean);
        if (!techs.length) return loadKevIntel(false);
        try {
            const res = await fetch('/api/v1/blueteam/kev/match', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ technologies: techs, include_live_feed: false })
            });
            const data = await res.json();
            renderKevList(targetEl, data.advisories || []);
            showToast(`Matched ${data.match_count || 0} KEV advisories for ${techs.join(', ')}.`, 'KEV Matcher', data.match_count ? 'warning' : 'success');
        } catch (_) {}
    }

    document.getElementById('ov-sync-kev-btn')?.addEventListener('click', () => loadKevIntel(true));
    document.getElementById('bt-kev-sync-btn')?.addEventListener('click', () => loadKevIntel(true));
    document.getElementById('ov-kev-match-btn')?.addEventListener('click', () =>
        runKevStackMatch(document.getElementById('ov-kev-query')?.value, document.getElementById('ov-kev-list'))
    );
    document.getElementById('bt-kev-match-btn')?.addEventListener('click', () =>
        runKevStackMatch(document.getElementById('bt-kev-input')?.value, document.getElementById('bt-kev-results'))
    );

    function renderOwaspTab(tabKey) {
        const grid = document.getElementById('ov-owasp-grid');
        if (!grid || !cachedOwaspData) return;
        const items = cachedOwaspData[tabKey] || [];
        grid.innerHTML = items.map(item => `
            <div class="owasp-chip"><code>${escapeHtml(item.id)}</code><span>${escapeHtml(item.name)}</span></div>
        `).join('');
    }

    document.querySelectorAll('[data-std-tab]').forEach(btn => {
        btn.addEventListener('click', () => {
            document.querySelectorAll('[data-std-tab]').forEach(b => b.classList.remove('active'));
            btn.classList.add('active');
            renderOwaspTab(btn.dataset.stdTab);
        });
    });

    async function loadToolMatrixAndStandards() {
        try {
            const [extRes, sastRes, stdRes] = await Promise.all([
                fetch('/api/external-tools').then(r => r.json()).catch(() => ({ tools: {} })),
                fetch('/api/v1/blueteam/sast/tools').then(r => r.json()).catch(() => ({ ecosystem_tools: {} })),
                fetch('/api/v1/blueteam/standards/owasp-2025').then(r => r.json()).catch(() => ({})),
            ]);
            const allTools = { ...(extRes.tools || {}), ...(sastRes.ecosystem_tools || {}) };
            const names = Object.keys(allTools).sort();
            const readyCount = names.filter(n => allTools[n]).length;
            const countBadge = document.getElementById('ov-tools-count');
            if (countBadge) {
                countBadge.textContent = `${readyCount}/${names.length} Installed`;
                countBadge.className = readyCount > 0 ? 'status-pill ok' : 'status-pill warn';
            }
            const matrix = document.getElementById('ov-tools-matrix');
            if (matrix) {
                matrix.innerHTML = names.map(name => {
                    const ok = Boolean(allTools[name]);
                    return `<span class="tool-pill ${ok ? 'ready' : 'missing'}" title="${ok ? 'Installed & ready' : 'Not installed on host'}"><span class="dot"></span>${escapeHtml(name)}</span>`;
                }).join('');
            }
            cachedOwaspData = stdRes;
            renderOwaspTab('web_top_10_2025');
        } catch (_) {}
    }

    // ── Inline Engagements & MITRE Matrix Views ─────
    async function loadEngagements() {
        const tbody = document.getElementById('engagements-list');
        if (!tbody) return;
        try {
            const res = await fetch('/api/v1/engagements');
            const items = await res.json();
            if (!Array.isArray(items) || !items.length) {
                tbody.innerHTML = '<tr><td colspan="5" class="empty-state">No engagements stored yet.</td></tr>';
                return;
            }
            tbody.innerHTML = items.map(e => `
                <tr>
                    <td class="mono-text">${escapeHtml(e.id)}</td>
                    <td><strong>${escapeHtml(e.name)}</strong></td>
                    <td><span class="status-pill">${escapeHtml(e.phase)}</span></td>
                    <td class="mono-text">${escapeHtml((e.allowed_domains || []).join(', '))}</td>
                    <td><span class="badge">${e.findings_count ?? 0}</span></td>
                </tr>
            `).join('');
        } catch (_) {}
    }

    document.getElementById('eng-refresh-btn')?.addEventListener('click', loadEngagements);
    document.getElementById('eng-create-btn')?.addEventListener('click', async () => {
        const name = document.getElementById('eng-name')?.value.trim();
        const domains = (document.getElementById('eng-domains')?.value || '').split(',').map(s => s.trim()).filter(Boolean);
        if (!name || !domains.length) return showToast('Enter an engagement name and at least one allowed domain.', 'Engagements', 'warning');
        try {
            const res = await fetch('/api/v1/engagements', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ name, allowed_domains: domains })
            });
            const data = await res.json();
            if (!res.ok) return showToast(data.detail || 'Could not create engagement.', 'Error', 'error');
            document.getElementById('eng-name').value = '';
            document.getElementById('eng-domains').value = '';
            showToast(`Engagement '${name}' created.`, 'Engagements', 'success');
            loadEngagements();
        } catch (_) {}
    });

    async function loadMitreMatrix() {
        try {
            const res = await fetch('/api/mitre/matrix');
            const data = await res.json();
            const tCount = document.getElementById('mitre-tactics-count');
            const rCount = document.getElementById('mitre-rules-count');
            const hCount = document.getElementById('mitre-hits-count');
            const sCount = document.getElementById('mitre-scans-count');
            if (tCount) tCount.textContent = String((data.tactics || []).length);
            if (rCount) rCount.textContent = String(data.mapped_vuln_types ?? 0);
            if (hCount) hCount.textContent = String(data.total_hits ?? 0);
            if (sCount) sCount.textContent = String(data.scans_analyzed ?? 0);
            const grid = document.getElementById('mitre-tactics-grid');
            if (grid) {
                grid.innerHTML = (data.tactics || []).map(t => `
                    <div class="owasp-chip"><code>${escapeHtml(t.id)}</code><span>${escapeHtml(t.name)}</span></div>
                `).join('');
            }
        } catch (_) {}
    }
    document.getElementById('mitre-refresh-btn')?.addEventListener('click', loadMitreMatrix);

    // ── Autonomous Corporate Playbooks ──────────────
    let cachedPlaybooks = [];
    let activePlaybookFilter = 'all';
    let activePlaybookRunId = null;
    let activePlaybookStages = [];

    function renderPlaybooksGrid() {
        const grid = document.getElementById('playbooks-grid');
        if (!grid) return;
        const list = cachedPlaybooks.filter(pb => activePlaybookFilter === 'all' || pb.tier === activePlaybookFilter);
        if (!list.length) {
            grid.innerHTML = '<div class="empty-state">No playbooks match this filter.</div>';
            return;
        }
        grid.innerHTML = '';
        list.forEach(pb => {
            const card = document.createElement('div');
            card.className = pb.locked ? 'playbook-card locked' : 'playbook-card';
            const badge = pb.requires_license
                ? (pb.locked ? '<span class="status-pill warn">Licensed · Locked</span>' : '<span class="status-pill ok">Licensed · Active</span>')
                : '<span class="status-pill ok">Core</span>';
            const stagesHtml = (pb.stages || []).map(st => `
                <div class="pb-stage-row">
                    <span class="pb-stage-name">${escapeHtml(st.name)}</span>
                    <span class="pb-stage-mods">${st.modules.length} mod${st.run_hardening ? ' + Hardening' : ''}${st.run_kev_match ? ' + KEV' : ''}</span>
                </div>
            `).join('');
            card.innerHTML = `
                <div class="pb-head">
                    <div>
                        <div class="pb-title">${escapeHtml(pb.name)}</div>
                        <div class="pb-scenario">${escapeHtml(pb.scenario)} (${escapeHtml(pb.estimated_time)})</div>
                    </div>
                    ${badge}
                </div>
                <p class="muted-desc" style="margin:0">${escapeHtml(pb.description)}</p>
                <div class="pb-stages">${stagesHtml}</div>
                <div class="pb-cli" title="CLI command">${escapeHtml(pb.cli_command)}</div>
                <div class="pb-footer">
                    <button class="pill-btn copy-cli-btn" type="button">Copy CLI</button>
                    <button class="btn-primary run-pb-btn" type="button">${pb.locked ? 'License Required' : 'Run Playbook'}</button>
                </div>
            `;
            card.querySelector('.copy-cli-btn').onclick = () => {
                const targetVal = document.getElementById('playbook-target-url')?.value.trim() || 'https://target.company.com';
                navigator.clipboard.writeText(`sentinel-playbook run ${pb.id} -u ${targetVal}`);
                showToast('CLI command copied.', 'Playbook', 'success', 2000);
            };
            card.querySelector('.run-pb-btn').onclick = () => launchPlaybook(pb);
            grid.appendChild(card);
        });
    }

    async function loadPlaybooks() {
        try {
            const res = await fetch('/api/playbooks');
            const data = await res.json();
            cachedPlaybooks = data.playbooks || [];
            const pill = document.getElementById('pb-count-pill');
            if (pill) pill.textContent = `${cachedPlaybooks.length} Scenarios`;
            renderPlaybooksGrid();
        } catch (_) {}
    }

    document.querySelectorAll('[data-pb-filter]').forEach(btn => {
        btn.addEventListener('click', () => {
            document.querySelectorAll('[data-pb-filter]').forEach(b => b.classList.remove('active'));
            btn.classList.add('active');
            activePlaybookFilter = btn.dataset.pbFilter || 'all';
            renderPlaybooksGrid();
        });
    });

    function renderPlaybookTimeline() {
        const tl = document.getElementById('pb-run-timeline');
        if (!tl) return;
        tl.innerHTML = activePlaybookStages.map(st => {
            const cls = st.status === 'completed' ? 'ok' : (st.status === 'running' ? 'warn' : '');
            return `
                <div class="stage-step">
                    <div>
                        <strong>${escapeHtml(st.name)}</strong>
                        <span class="mono-text" style="margin-left:8px;font-size:11px;color:var(--text-3)">${escapeHtml((st.modules || []).join(', '))}</span>
                    </div>
                    <div class="row-inline">
                        <span class="mono-text" style="font-size:11px">${st.findings_count ?? 0} findings</span>
                        <span class="status-pill ${cls}">${escapeHtml(st.status || 'pending')}</span>
                    </div>
                </div>
            `;
        }).join('');
    }

    async function launchPlaybook(pb) {
        const url = document.getElementById('playbook-target-url')?.value.trim();
        if (!url) return showToast('Enter an authorized target URL first.', 'Playbook', 'warning');
        try {
            const res = await fetch(`/api/playbooks/${encodeURIComponent(pb.id)}/run`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ url })
            });
            const data = await res.json();
            if (!res.ok) {
                showToast(data.detail || 'Playbook rejected.', res.status === 403 ? 'Offensive License Required' : 'Error', 'error', 7000);
                return;
            }
            activePlaybookRunId = data.run_id;
            activePlaybookStages = (pb.stages || []).map(s => ({ ...s, status: 'pending', findings_count: 0 }));
            const card = document.getElementById('playbook-runner-card');
            card?.classList.remove('hidden');
            const titleEl = document.getElementById('pb-run-title');
            if (titleEl) titleEl.textContent = `${pb.name} (${data.run_id})`;
            const statusEl = document.getElementById('pb-run-status');
            if (statusEl) { statusEl.textContent = 'Running'; statusEl.className = 'status-pill warn'; }
            const sumEl = document.getElementById('pb-run-summary');
            if (sumEl) sumEl.innerHTML = '';
            renderPlaybookTimeline();
            card?.scrollIntoView({ behavior: 'smooth' });
            showToast(`Started autonomous playbook '${pb.name}'.`, 'Playbook', 'success');
        } catch (_) {
            showToast('Failed to start playbook.', 'Error', 'error');
        }
    }

    function handlePlaybookEvent(ev) {
        if (!activePlaybookRunId || ev.run_id !== activePlaybookRunId) return;
        const statusEl = document.getElementById('pb-run-status');
        const sumEl = document.getElementById('pb-run-summary');
        if (ev.type === 'playbook_stage_start' || ev.type === 'playbook_stage_complete') {
            if (typeof ev.stage_index === 'number' && activePlaybookStages[ev.stage_index]) {
                activePlaybookStages[ev.stage_index] = ev.stage;
                renderPlaybookTimeline();
            }
        } else if (ev.type === 'playbook_complete' && ev.report) {
            const r = ev.report;
            if (statusEl) { statusEl.textContent = `Completed (${r.duration_seconds}s)`; statusEl.className = 'status-pill ok'; }
            if (sumEl) {
                sumEl.innerHTML = `
                    <div class="row-inline">
                        <span class="status-pill">Findings: ${r.total_vulnerabilities}</span>
                        ${r.hardening_grade ? `<span class="status-pill ok">Hardening: ${escapeHtml(r.hardening_grade)} (${r.hardening_score}/100)</span>` : ''}
                        ${r.evidence_id ? `<span class="status-pill">Evidence: ${escapeHtml(r.evidence_id)}</span>` : ''}
                        <a class="pill-btn" href="/api/scans/${encodeURIComponent(r.run_id)}/export?format=pdf">Export PDF</a>
                        <a class="pill-btn" href="/api/scans/${encodeURIComponent(r.run_id)}/export?format=md">Export MD</a>
                        <a class="pill-btn" href="/api/scans/${encodeURIComponent(r.run_id)}/export?format=txt">Export TXT</a>
                        <a class="pill-btn" href="/api/scans/${encodeURIComponent(r.run_id)}/export?format=json">Export JSON</a>
                        <a class="pill-btn" href="/api/scans/${encodeURIComponent(r.run_id)}/export?format=sarif">Export SARIF</a>
                        <a class="pill-btn" href="/api/scans/${encodeURIComponent(r.run_id)}/export?format=html">Export HTML</a>
                    </div>
                `;
            }
            showToast(`Playbook completed with ${r.total_vulnerabilities} finding(s).`, 'Playbook Done', 'success');
        } else if (ev.type === 'playbook_error') {
            if (statusEl) { statusEl.textContent = 'Failed'; statusEl.className = 'status-pill danger'; }
            showToast(ev.error || 'Playbook execution failed.', 'Playbook Error', 'error');
        }
    }

    // ── Repo Security Audit (Multi-Language Endpoints, SAST, CI/CD, Supply Chain) ──
    const repoAuditRunBtn = document.getElementById('repo-audit-run-btn');
    const repoAuditPathInput = document.getElementById('repo-audit-path');
    const repoAuditResults = document.getElementById('repo-audit-results');

    if (repoAuditRunBtn) {
        repoAuditRunBtn.addEventListener('click', async () => {
            const path = (repoAuditPathInput?.value || '.').trim() || '.';
            const orig = repoAuditRunBtn.textContent;
            repoAuditRunBtn.disabled = true;
            repoAuditRunBtn.textContent = 'Auditing...';
            try {
                const res = await fetch('/api/v1/blueteam/repo-audit', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ path })
                });
                const data = await res.json();
                if (!res.ok) throw new Error(data.detail || 'Repo audit failed');
                if (repoAuditResults) {
                    const ep = data.endpoints || {};
                    const sc = data.supply_chain || {};
                    const sec = data.secrets || {};
                    const unguardedRows = (ep.unguarded || []).slice(0, 15).map(item =>
                        `<tr><td class="mono-text">${escapeHtml(item.location)}</td><td class="mono-text">${escapeHtml(item.endpoint)}</td><td><span class="badge">${escapeHtml(item.framework)}</span></td></tr>`
                    ).join('') || '<tr><td colspan="3" class="empty-state">No unguarded endpoints detected.</td></tr>';
                    const findingRows = (data.findings || []).slice(0, 40).map(f =>
                        `<tr><td><span class="badge badge-${escapeHtml(f.severity || 'info')}">${escapeHtml(String(f.severity || 'info').toUpperCase())}</span></td><td><strong>${escapeHtml(f.title)}</strong><div class="muted-desc" style="margin:2px 0 0">${escapeHtml(f.description || '')}</div></td><td class="mono-text">${escapeHtml(f.cwe_id || 'N/A')}</td><td>${escapeHtml(f.remediation || '')}</td></tr>`
                    ).join('') || '<tr><td colspan="4" class="empty-state">No findings detected.</td></tr>';

                    repoAuditResults.innerHTML = `
                        <div class="stats-row mb-12">
                            <div class="stat-card"><div class="stat-label">Audit Score</div><div class="stat-value">${data.score}/100</div><div class="stat-sub">${data.files_scanned} files scanned</div></div>
                            <div class="stat-card"><div class="stat-label">Unguarded Endpoints</div><div class="stat-value stat-danger">${ep.unguarded_count || 0}</div><div class="stat-sub">of ${ep.total || 0} discovered</div></div>
                            <div class="stat-card"><div class="stat-label">Secrets / .env</div><div class="stat-value">${(sec.masked_candidates || []).length + (sec.tracked_env_files || []).length}</div><div class="stat-sub">${sec.git_tracked_only ? 'git-tracked' : 'all files'}</div></div>
                            <div class="stat-card"><div class="stat-label">CI/CD &amp; Supply Chain</div><div class="stat-value">${(data.ci_cd || []).length + (sc.notes || []).length + (sc.install_scripts || []).length}</div><div class="stat-sub">Lockfiles: ${(sc.lockfiles || []).join(', ') || 'none'}</div></div>
                        </div>
                        <h3 style="margin:14px 0 8px;font-size:13px">Unguarded Endpoints (Verify Intended Access Control)</h3>
                        <table class="data-table mb-12"><thead><tr><th>Location</th><th>Endpoint</th><th>Framework</th></tr></thead><tbody>${unguardedRows}</tbody></table>
                        <h3 style="margin:14px 0 8px;font-size:13px">Findings (Static Patterns · Secrets · Supply Chain · CI/CD)</h3>
                        <table class="data-table"><thead><tr><th>Severity</th><th>Finding</th><th>CWE</th><th>Remediation</th></tr></thead><tbody>${findingRows}</tbody></table>
                    `;
                    repoAuditResults.style.display = 'block';
                }
            } catch (err) {
                showToast(err.message || 'Repo audit failed', 'Repo Audit Error', 'error');
            } finally {
                repoAuditRunBtn.disabled = false;
                repoAuditRunBtn.textContent = orig;
            }
        });
    }

    document.addEventListener('click', async (e) => {
        const expBtn = e.target.closest('.repo-audit-export-btn');
        if (!expBtn) return;
        const fmt = expBtn.dataset.format || 'pdf';
        const path = (repoAuditPathInput?.value || '.').trim() || '.';
        try {
            const res = await fetch(`/api/v1/blueteam/repo-audit/export?format=${encodeURIComponent(fmt)}`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ path })
            });
            if (!res.ok) {
                const err = await res.json().catch(() => ({}));
                throw new Error(err.detail || 'Export failed');
            }
            const blob = await res.blob();
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = `sentinel_repo_audit.${fmt}`;
            document.body.appendChild(a);
            a.click();
            a.remove();
            URL.revokeObjectURL(url);
        } catch (err) {
            showToast(err.message || 'Repo audit export failed', 'Export Error', 'error');
        }
    });

    // ── Init ────────────────────────────────────────
    loadOverview();
    loadKevIntel(false);
    loadToolMatrixAndStandards();
    loadLicenseStatus();
    initializeMatrix();
    loadSettings();
    initPayloadCategories();

    // Load blue team data when navigating to it
    const origNavHandler = document.querySelectorAll('.nav-item');
    origNavHandler.forEach(link => {
        link.addEventListener('click', () => {
            if (link.dataset.target === 'blueteam-view') loadIncidents();
        });
    });
});
