/**
 * scanner.js — Network scan controls, card rendering, filtering
 */

let allNetworkAssessments = {};
let currentFilter = 'all';
let currentSearch = '';

// ── Start / Stop Scan ─────────────────────────────────────────────────────────
async function startScan() {
    const iface = document.getElementById('scan-interface').value;
    const method = document.getElementById('scan-method').value;
    const duration = document.getElementById('scan-duration').value;

    // Reset UI
    AppState.networks = [];
    allNetworkAssessments = {};
    document.getElementById('networks-grid').innerHTML = '';
    document.getElementById('scan-empty').style.display = 'none';
    document.getElementById('filter-bar').style.display = 'none';

    // Show progress
    document.getElementById('scan-progress-wrap').style.display = 'block';
    document.getElementById('scan-progress-fill').style.width = '0%';
    document.getElementById('btn-scan-start').style.display = 'none';
    document.getElementById('btn-scan-stop').style.display = 'flex';

    try {
        const res = await fetch('/api/scan/start', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ interface: iface === 'auto' ? null : iface, method, duration: parseInt(duration) })
        });
        if (!res.ok) {
            const err = await res.json();
            showToast(err.error || 'Could not start scan', 'error');
            scanComplete();
        }
    } catch (e) {
        showToast('Failed to connect to server', 'error');
        scanComplete();
    }
}

async function stopScan() {
    await fetch('/api/scan/stop', { method: 'POST' });
    scanComplete();
    showToast('Scan stopped', 'info');
}

function scanComplete() {
    document.getElementById('scan-progress-wrap').style.display = 'none';
    document.getElementById('btn-scan-start').style.display = 'flex';
    document.getElementById('btn-scan-stop').style.display = 'none';

    if (AppState.networks.length > 0) {
        document.getElementById('filter-bar').style.display = 'flex';
        document.getElementById('filter-count').textContent = `${AppState.networks.length} networks`;
        // Store assessments
        const env = AppState.environment || {};
        (env.assessments || []).forEach(a => { allNetworkAssessments[a.bssid] = a; });
        // Re-render all cards cleanly
        renderAllNetworks(AppState.networks, AppState.environment);
    } else {
        document.getElementById('scan-empty').style.display = 'flex';
        document.getElementById('scan-empty').style.flexDirection = 'column';
        document.getElementById('scan-empty').style.alignItems = 'center';
    }
}

// ── Render Networks ───────────────────────────────────────────────────────────
function renderAllNetworks(networks, environment) {
    const grid = document.getElementById('networks-grid');
    grid.innerHTML = '';
    allNetworkAssessments = {};
    (environment?.assessments || []).forEach(a => { allNetworkAssessments[a.bssid] = a; });

    document.getElementById('filter-bar').style.display = 'flex';
    document.getElementById('filter-count').textContent = `${networks.length} networks`;
    document.getElementById('scan-empty').style.display = 'none';

    networks.forEach(n => renderNetworkCard(n));
}

function renderNetworkCard(network) {
    const grid = document.getElementById('networks-grid');
    const assessment = allNetworkAssessments[network.bssid] || {};
    const riskLevel = assessment.risk_level || 'UNKNOWN';
    const riskScore = assessment.risk_score ?? '?';

    // Remove existing card if re-rendering
    const existing = document.getElementById(`card-${network.bssid?.replace(/:/g, '')}`);
    if (existing) existing.remove();

    const card = document.createElement('div');
    card.className = `network-card risk-${riskLevel}`;
    card.id = `card-${network.bssid?.replace(/:/g, '')}`;

    // Threat tags
    const threats = buildThreatTags(network, assessment);

    card.innerHTML = `
    <div class="network-card-top">
      <div>
        <div class="network-ssid" title="${network.ssid || '<Hidden>'}">${network.ssid || '<Hidden>'}</div>
        <div class="network-bssid">${network.bssid || 'Unknown'}</div>
      </div>
      <div class="network-badge-wrap">
        <span class="risk-badge risk-${riskLevel}">${riskLevel} ${riskScore}</span>
        <span class="enc-badge enc-${network.encryption || 'Unknown'}">${network.encryption || 'Unknown'}</span>
      </div>
    </div>
    <div class="network-stats">
      <div class="net-stat">
        <div class="net-stat-val">${network.channel || '—'}</div>
        <div class="net-stat-lbl">Channel</div>
      </div>
      <div class="net-stat">
        <div class="net-stat-val">${network.band || '—'}</div>
        <div class="net-stat-lbl">Band</div>
      </div>
      <div class="net-stat">
        <div class="signal-bar-wrap">
          ${buildSignalBars(network.signal_percent || 0)}
          <span class="net-stat-val" style="font-size:0.75rem">${network.signal_strength || '—'}dBm</span>
        </div>
        <div class="net-stat-lbl">Signal</div>
      </div>
    </div>
    ${threats ? `<div class="network-threats">${threats}</div>` : ''}
  `;

    card.addEventListener('click', () => {
        openModal(network, assessment);
    });

    // Apply filter
    if (shouldShowCard(network, assessment)) {
        grid.appendChild(card);
    } else {
        card.style.display = 'none';
        grid.appendChild(card);
    }
}

function buildThreatTags(network, assessment) {
    const tags = [];
    if (network.encryption === 'Open') tags.push('<span class="threat-tag">No Encryption</span>');
    if (network.encryption === 'WEP') tags.push('<span class="threat-tag">WEP</span>');
    if (network.encryption === 'WPA') tags.push('<span class="threat-tag warn">WPA/TKIP</span>');
    if (network.wps_enabled) tags.push('<span class="threat-tag warn">WPS</span>');
    if (network.hidden) tags.push('<span class="threat-tag info">Hidden SSID</span>');
    if (network.vendor) tags.push(`<span class="threat-tag info">${network.vendor}</span>`);
    return tags.join('');
}

// ── Filtering ─────────────────────────────────────────────────────────────────
function filterNetworks(filter, btn) {
    currentFilter = filter;
    document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
    if (btn) btn.classList.add('active');
    applyFilters();
}

function filterSearch(query) {
    currentSearch = query.toLowerCase();
    applyFilters();
}

function shouldShowCard(network, assessment) {
    const riskLevel = assessment?.risk_level || 'UNKNOWN';
    const enc = network.encryption || '';

    // Filter
    if (currentFilter === 'critical' && riskLevel !== 'CRITICAL') return false;
    if (currentFilter === 'open' && enc !== 'Open') return false;
    if (currentFilter === 'wep' && enc !== 'WEP') return false;
    if (currentFilter === 'wps' && !network.wps_enabled) return false;
    if (currentFilter === 'secure' && !['WPA2', 'WPA3'].includes(enc)) return false;

    // Search
    if (currentSearch) {
        const ssid = (network.ssid || '').toLowerCase();
        const bssid = (network.bssid || '').toLowerCase();
        if (!ssid.includes(currentSearch) && !bssid.includes(currentSearch)) return false;
    }

    return true;
}

function applyFilters() {
    let visible = 0;
    AppState.networks.forEach(network => {
        const assessment = allNetworkAssessments[network.bssid] || {};
        const card = document.getElementById(`card-${network.bssid?.replace(/:/g, '')}`);
        if (card) {
            const show = shouldShowCard(network, assessment);
            card.style.display = show ? 'block' : 'none';
            if (show) visible++;
        }
    });
    document.getElementById('filter-count').textContent = `${visible} of ${AppState.networks.length} networks`;
}

// ── My Network ─────────────────────────────────────────────────────────────────
async function autoDetectNetwork() {
    showToast('Detecting your network...', 'info');
    try {
        const res = await fetch('/api/analyze/own', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({}) });
        const data = await res.json();
        const net = data.network || {};

        document.getElementById('mynet-ssid').value = net.ssid || '';
        document.getElementById('mynet-bssid').value = net.bssid || '';
        document.getElementById('mynet-channel').value = net.channel || '';
        document.getElementById('mynet-signal').value = net.signal_strength || '';

        if (net.encryption) {
            const sel = document.getElementById('mynet-encryption');
            for (let opt of sel.options) {
                if (opt.value === net.encryption) { opt.selected = true; break; }
            }
        }

        if (data.assessment) {
            renderMyNetworkResult(net, data.assessment);
        }
        showToast(`Detected: ${net.ssid || 'Unknown network'}`, 'success');
    } catch (e) {
        showToast('Could not detect network', 'error');
    }
}

async function analyzeMyNetwork() {
    const network = {
        ssid: document.getElementById('mynet-ssid').value.trim(),
        bssid: document.getElementById('mynet-bssid').value.trim(),
        channel: parseInt(document.getElementById('mynet-channel').value) || 0,
        signal_strength: parseInt(document.getElementById('mynet-signal').value) || -70,
        encryption: document.getElementById('mynet-encryption').value || 'Unknown',
        wps_enabled: document.getElementById('mynet-wps').value === 'true',
    };

    network.signal_percent = Math.max(0, Math.min(100, 2 * (network.signal_strength + 100)));
    if (!network.ssid) {
        showToast('Please enter an SSID or use Auto-Detect', 'error');
        return;
    }

    showToast('Analyzing network security...', 'info');
    try {
        const res = await fetch('/api/analyze/network', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ network })
        });
        const assessment = await res.json();
        renderMyNetworkResult(network, assessment);
    } catch (e) {
        showToast('Analysis failed', 'error');
    }
}

function renderMyNetworkResult(network, assessment) {
    const el = document.getElementById('mynet-result-wrap');
    const empty = document.getElementById('mynet-empty');
    if (!el) return;

    const riskLevel = assessment.risk_level || 'UNKNOWN';
    const riskScore = assessment.risk_score || 0;
    const vulns = assessment.vulnerabilities || [];
    const recs = assessment.recommendations || [];
    const riskColors = { CRITICAL: '#ff2442', HIGH: '#ff7733', MEDIUM: '#ffd93d', LOW: '#44e88a', SAFE: '#00d4ff', UNKNOWN: '#5a7490' };
    const color = riskColors[riskLevel] || '#5a7490';

    el.innerHTML = `
    <div class="glass-card mynet-result-card">
      <div class="mynet-score-section">
        ${buildScoreRing(riskScore, riskLevel)}
        <div class="score-label">Risk Score</div>
        <div class="mynet-risk-level" style="color:${color}">${riskLevel}</div>
        <div style="font-size:0.85rem;color:var(--text-2);margin-top:10px;max-width:400px;margin-left:auto;margin-right:auto;line-height:1.6">${assessment.summary || ''}</div>
      </div>
      ${vulns.length ? `
        <h4 style="margin-bottom:12px;font-size:0.95rem">Security Findings (${vulns.length})</h4>
        <div class="vuln-list">
          ${vulns.map(v => `
            <div class="vuln-item">
              <div class="vuln-header">
                <span class="vuln-sev sev-${v.severity}">${v.severity}</span>
                <span class="vuln-title">${v.title}</span>
              </div>
              <div class="vuln-desc">${v.description}</div>
              <div class="vuln-rec">💡 ${v.recommendation}</div>
            </div>`).join('')}
        </div>` : ''}
      ${recs.length ? `
        <h4 style="margin:20px 0 12px;font-size:0.95rem">Recommendations</h4>
        <div class="recs-list">
          ${recs.map((r, i) => `<div class="rec-item"><span class="rec-num">${i + 1}.</span><span>${r}</span></div>`).join('')}
        </div>` : ''}
    </div>`;

    el.style.display = 'block';
    if (empty) empty.style.display = 'none';
}

window.startScan = startScan;
window.stopScan = stopScan;
window.scanComplete = scanComplete;
window.renderAllNetworks = renderAllNetworks;
window.renderNetworkCard = renderNetworkCard;
window.filterNetworks = filterNetworks;
window.filterSearch = filterSearch;
window.autoDetectNetwork = autoDetectNetwork;
window.analyzeMyNetwork = analyzeMyNetwork;
