// Engagements page. Kept out of the HTML so the dashboard CSP can forbid inline script.
const API_BASE = '/api/v1/engagements';
let selectedId = null;

function showCreateModal() {
    document.getElementById('create-modal').classList.add('active');
}

function hideCreateModal() {
    document.getElementById('create-modal').classList.remove('active');
}

function el(tag, text, className) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text != null) node.textContent = text;
    return node;
}

function clear(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
}

async function readError(response) {
    try {
        const body = await response.json();
        return body.detail || 'Request failed';
    } catch (_) {
        return 'Request failed';
    }
}

async function createCampaign() {
    const name = document.getElementById('campaign-name').value.trim();
    const description = document.getElementById('campaign-desc').value.trim();
    const domains = document.getElementById('campaign-domains').value.split(',').map(function(d) { return d.trim(); }).filter(Boolean);
    const objectives = document.getElementById('campaign-objectives').value.split(',').map(function(o) { return o.trim(); }).filter(Boolean);
    if (!name || domains.length === 0) {
        alert('Name and at least one domain are required.');
        return;
    }
    const response = await fetch(API_BASE, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: name, description: description, allowed_domains: domains, objectives: objectives })
    });
    if (!response.ok) {
        alert(await readError(response));
        return;
    }
    hideCreateModal();
    const created = await response.json();
    await loadCampaigns();
    viewCampaign(created.id);
}

function renderCampaignRow(campaign) {
    const tr = document.createElement('tr');
    tr.appendChild(el('td', null)).appendChild(el('strong', campaign.name));
    tr.appendChild(el('td', null)).appendChild(el('span', campaign.phase, 'phase-badge phase-' + campaign.phase));
    tr.appendChild(el('td', null)).appendChild(el('span', campaign.status, 'status-' + campaign.status));
    tr.appendChild(el('td', String(campaign.targets_count || 0)));
    tr.appendChild(el('td', String(campaign.findings_count || 0)));
    tr.appendChild(el('td', String(campaign.critical_findings || 0), 'severity-critical'));
    const button = el('button', 'Open', 'btn btn-small');
    button.type = 'button';
    button.addEventListener('click', function() { viewCampaign(campaign.id); });
    const actions = el('td');
    actions.appendChild(button);
    tr.appendChild(actions);
    return tr;
}

async function loadCampaigns() {
    const tbody = document.getElementById('campaigns-body');
    clear(tbody);
    let response;
    try {
        response = await fetch(API_BASE);
    } catch (_) {
        tbody.appendChild(emptyRow('Engagement API is not reachable.'));
        return;
    }
    if (!response.ok) {
        tbody.appendChild(emptyRow(await readError(response)));
        return;
    }
    const campaigns = await response.json();
    if (!campaigns.length) {
        tbody.appendChild(emptyRow('No engagements yet.'));
        return;
    }
    let active = 0;
    let targets = 0;
    let critical = 0;
    let services = 0;
    campaigns.forEach(function(campaign) {
        if (campaign.status === 'active') active += 1;
        targets += campaign.targets_count || 0;
        critical += campaign.critical_findings || 0;
        services += campaign.services_count || 0;
        tbody.appendChild(renderCampaignRow(campaign));
    });
    document.getElementById('active-campaigns').textContent = String(active);
    document.getElementById('total-targets').textContent = String(targets);
    document.getElementById('critical-findings').textContent = String(critical);
    document.getElementById('service-count').textContent = String(services);
}

function emptyRow(message) {
    const tr = document.createElement('tr');
    const td = el('td', message);
    td.colSpan = 7;
    td.style.textAlign = 'center';
    td.style.color = 'var(--text-secondary)';
    td.style.padding = '2rem';
    tr.appendChild(td);
    return tr;
}

function showFindings(findings) {
    const feed = document.getElementById('findings-feed');
    clear(feed);
    if (!findings.length) {
        feed.appendChild(el('div', 'No findings yet.', 'finding-item'));
        return;
    }
    findings.slice(0, 40).forEach(function(finding) {
        const row = el('div', null, 'finding-item');
        const dot = el('span', '', 'finding-dot ' + (finding.severity || 'low'));
        const text = el('div');
        text.appendChild(el('strong', finding.severity.toUpperCase() + ' '));
        text.appendChild(document.createTextNode(finding.title));
        const meta = el('div', (finding.module || '') + (finding.target ? ' · ' + finding.target : ''));
        meta.style.color = 'var(--text-secondary)';
        meta.style.fontSize = '0.8rem';
        text.appendChild(meta);
        row.appendChild(dot);
        row.appendChild(text);
        feed.appendChild(row);
    });
}

async function viewCampaign(id) {
    const response = await fetch(API_BASE + '/' + encodeURIComponent(id));
    if (!response.ok) {
        alert(await readError(response));
        return;
    }
    const engagement = await response.json();
    selectedId = engagement.id;
    document.getElementById('workbar').style.display = 'flex';
    const report = document.getElementById('phase-progress');
    clear(report);
    report.appendChild(el('p', engagement.name));
    report.appendChild(el('p', 'Scope: ' + (engagement.allowed_domains || []).join(', ')));
    report.appendChild(el('p', 'Phase: ' + engagement.phase));
    showFindings(engagement.findings || []);
}

async function postStep(step) {
    if (!selectedId) return;
    const url = document.getElementById('work-url').value.trim();
    if ((step === 'scan' || step === 'verify') && !url) {
        alert('Enter an in-scope URL.');
        return;
    }
    const note = document.getElementById('work-note');
    note.textContent = step === 'report' ? 'Writing report...' : 'Running ' + step + '...';
    const response = await fetch(API_BASE + '/' + encodeURIComponent(selectedId) + '/' + step, {
        method: step === 'report' ? 'GET' : 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: step === 'report' ? undefined : JSON.stringify({ url: url })
    });
    if (!response.ok) {
        note.textContent = await readError(response);
        return;
    }
    const data = await response.json();
    if (step === 'report') {
        const report = document.getElementById('phase-progress');
        clear(report);
        const pre = el('pre', data.markdown, 'report-view');
        report.appendChild(pre);
        note.textContent = 'Report: ' + data.path;
    } else {
        note.textContent = (data.detail || data.status || 'Done') + (data.findings_added != null ? ' · ' + data.findings_added + ' new findings' : '');
        if (data.incidents_opened) note.textContent += ' · ' + data.incidents_opened + ' incidents opened';
    }
    await loadCampaigns();
    if (step !== 'report') await viewCampaign(selectedId);
}

document.getElementById('new-engagement-btn').addEventListener('click', showCreateModal);
document.getElementById('create-cancel-btn').addEventListener('click', hideCreateModal);
document.getElementById('create-submit-btn').addEventListener('click', createCampaign);
document.getElementById('scan-btn').addEventListener('click', function() { postStep('scan'); });
document.getElementById('verify-btn').addEventListener('click', function() { postStep('verify'); });
document.getElementById('report-btn').addEventListener('click', function() { postStep('report'); });

document.getElementById('findings-feed').appendChild(el('div', 'Open an engagement.', 'finding-item'));
document.getElementById('phase-progress').appendChild(el('p', 'Open an engagement, then write the report.'));
loadCampaigns();
