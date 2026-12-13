// MITRE ATT&CK map page. Kept out of the HTML so the dashboard CSP can forbid inline script.
const API_BASE = '/api/v1';

function createElement(tag, attrs, children) {
    const el = document.createElement(tag);
    if (attrs) {
        for (const [key, value] of Object.entries(attrs)) {
            if (key === 'className') el.className = value;
            else el.setAttribute(key, value);
        }
    }
    if (children) {
        const arr = Array.isArray(children) ? children : [children];
        for (const child of arr) {
            if (typeof child === 'string') el.appendChild(document.createTextNode(child));
            else if (child) el.appendChild(child);
        }
    }
    return el;
}

function clearElement(el) {
    while (el.firstChild) el.removeChild(el.firstChild);
}

function getHeatClass(count) {
    if (count === 0) return 'heat-0';
    if (count === 1) return 'heat-1';
    if (count === 2) return 'heat-2';
    if (count === 3) return 'heat-3';
    return 'heat-high';
}

function getRiskClass(score) {
    if (score >= 70) return 'risk-high';
    if (score >= 40) return 'risk-medium';
    return 'risk-low';
}

async function loadCampaignOptions() {
    try {
        const response = await fetch(API_BASE + '/campaigns');
        if (!response.ok) return;
        const campaigns = await response.json();
        const select = document.getElementById('campaign-select');
        campaigns.forEach(function(c) {
            const option = createElement('option', { value: c.id }, c.name);
            select.appendChild(option);
        });
    } catch (err) {
        console.log('Campaigns not available');
    }
}

async function loadMITREMatrix(campaignId) {
    const container = document.getElementById('mitre-matrix');
    clearElement(container);

    try {
        let url = API_BASE + '/threats/mitre-matrix';
        if (campaignId) url += '?campaign_id=' + encodeURIComponent(campaignId);

        let response = await fetch(url);
        if (!response.ok && !campaignId) {
            // Local dashboard: no enterprise API, use the scan-history matrix it serves.
            response = await fetch('/api/mitre/matrix');
        }
        if (!response.ok) {
            container.appendChild(createElement('p', { style: 'color:var(--text-secondary);' }, 'MITRE matrix API not available.'));
            return;
        }

        const data = await response.json();
        let tacticsWithTech = 0;
        let totalFindings = 0;

        data.tactics.forEach(function(tactic) {
            const column = createElement('div', { className: 'tactic-column' });
            column.appendChild(createElement('div', { className: 'tactic-header' }, tactic.name));

            if (tactic.techniques.length > 0) {
                tacticsWithTech++;
                tactic.techniques.forEach(function(tech) {
                    totalFindings += tech.count;
                    const heatClass = getHeatClass(tech.count);

                    const cell = createElement('div', { className: 'technique-cell ' + heatClass });
                    cell.appendChild(createElement('span', { className: 'tech-id' }, tech.id));
                    cell.appendChild(createElement('span', { className: 'tech-name' }, tech.name));
                    if (tech.count > 0) {
                        cell.appendChild(createElement('span', { className: 'tech-count' }, String(tech.count)));
                    }
                    column.appendChild(cell);
                });
            } else {
                const empty = createElement('div', {
                    className: 'technique-cell heat-0',
                    style: 'color:var(--text-secondary);text-align:center;font-style:italic;'
                }, 'No detections');
                column.appendChild(empty);
            }

            container.appendChild(column);
        });

        document.getElementById('stat-tactics').textContent = String(tacticsWithTech);
        document.getElementById('stat-techniques').textContent = String(data.total_techniques_covered ?? 0);
        document.getElementById('stat-findings').textContent = String(totalFindings);

    } catch (err) {
        container.appendChild(createElement('p', { style: 'color:var(--text-secondary);' }, 'Error loading MITRE matrix: ' + err.message));
    }
}

async function loadAttackChains(campaignId) {
    const container = document.getElementById('attack-chains-container');
    clearElement(container);

    if (!campaignId) {
        container.appendChild(createElement('p', { style: 'color:var(--text-secondary);' }, 'Select a campaign to view attack chains.'));
        return;
    }

    try {
        const response = await fetch(API_BASE + '/threats/attack-paths/' + encodeURIComponent(campaignId));
        if (!response.ok) return;

        const data = await response.json();

        if (data.paths.length === 0) {
            container.appendChild(createElement('p', { style: 'color:var(--text-secondary);' }, 'No attack chains detected for this campaign.'));
            return;
        }

        data.paths.forEach(function(path) {
            const card = createElement('div', { className: 'chain-card' });

            const riskClass = getRiskClass(path.risk_score);
            const riskSpan = createElement('span', { className: 'chain-risk ' + riskClass }, 'Risk: ' + path.risk_score.toFixed(1));
            const titleDiv = createElement('div', { className: 'chain-title' }, [path.chain_title, riskSpan]);
            card.appendChild(titleDiv);
            card.appendChild(createElement('p', { style: 'font-size:0.85rem;color:var(--text-secondary);' }, path.description));

            const stepsDiv = createElement('div', { className: 'chain-steps' });
            path.steps.forEach(function(step, index) {
                if (index > 0) {
                    stepsDiv.appendChild(createElement('span', { className: 'chain-arrow' }, '->'));
                }
                const stepEl = createElement('span', { className: 'chain-step' }, [
                    createElement('strong', null, step.type),
                    document.createTextNode(': ' + step.title.substring(0, 40))
                ]);
                stepsDiv.appendChild(stepEl);
            });
            card.appendChild(stepsDiv);

            container.appendChild(card);
        });

    } catch (err) {
        container.appendChild(createElement('p', { style: 'color:var(--text-secondary);' }, 'Error loading attack chains.'));
    }
}

// Event listeners
document.getElementById('campaign-select').addEventListener('change', function() {
    const campaignId = this.value;
    loadMITREMatrix(campaignId);
    loadAttackChains(campaignId);
});

// Initialize
loadCampaignOptions();
loadMITREMatrix('');
