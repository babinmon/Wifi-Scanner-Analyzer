/**
 * app.js — Main SPA controller
 * Handles tab navigation, WebSocket, toasts, and global state
 */

// ── Global State ────────────────────────────────────────────────────────────
const AppState = {
  networks: [],
  environment: {},
  scanId: null,
  socket: null,
  systemStatus: {},
  myNetworkResult: null,
};

// ── Socket.IO ────────────────────────────────────────────────────────────────
function initSocket() {
  AppState.socket = io();

  AppState.socket.on('connect', () => {
    setStatus('online', 'Connected');
    AppState.socket.emit('request_results');
  });

  AppState.socket.on('disconnect', () => setStatus('error', 'Disconnected'));

  AppState.socket.on('scan_progress', ({ progress, message }) => {
    document.getElementById('scan-progress-fill').style.width = progress + '%';
    document.getElementById('scan-progress-msg').textContent = message;
  });

  AppState.socket.on('network_discovered', ({ network }) => {
    if (!AppState.networks.find(n => n.bssid === network.bssid)) {
      AppState.networks.push(network);
      renderNetworkCard(network);
      document.getElementById('scan-empty').style.display = 'none';
    }
  });

  AppState.socket.on('scan_complete', (data) => {
    AppState.networks = data.networks || [];
    AppState.environment = data.environment || {};
    AppState.scanId = data.scan_id;

    scanComplete();
    updateDashboard();
    showToast(`Scan complete — ${AppState.networks.length} networks found`, 'success');
  });

  AppState.socket.on('scan_error', ({ error }) => {
    scanComplete();
    showToast(`Scan error: ${error}`, 'error');
  });
}

// ── Status ────────────────────────────────────────────────────────────────────
function setStatus(state, text) {
  const dot = document.getElementById('status-dot');
  const label = document.getElementById('status-text');
  dot.className = 'status-dot ' + state;
  label.textContent = text;
}

// ── Tab Navigation ────────────────────────────────────────────────────────────
function switchTab(name) {
  document.querySelectorAll('.nav-tab').forEach(t => t.classList.remove('active'));
  document.querySelectorAll('.tab-panel').forEach(p => p.classList.remove('active'));
  const tab = document.getElementById('tab-' + name);
  const panel = document.getElementById('panel-' + name);
  if (tab) tab.classList.add('active');
  if (panel) panel.classList.add('active');

  if (name === 'history') loadHistory();
  if (name === 'dashboard' && AppState.networks.length) updateDashboard();
}

document.addEventListener('DOMContentLoaded', () => {
  document.querySelectorAll('.nav-tab').forEach(btn => {
    btn.addEventListener('click', () => switchTab(btn.dataset.tab));
  });
  initSocket();
  loadSystemStatus();
  loadHistory();

  // ── Auto-refresh tool status every 15s so Kismet LED turns green
  //    the moment Kismet starts — without a page reload.
  setInterval(loadSystemStatus, 15000);

  // ── Make the Kismet badge clickable for an instant forced re-check
  const kismetBadge = document.getElementById('badge-kismet');
  if (kismetBadge) {
    kismetBadge.style.cursor = 'pointer';
    kismetBadge.title = 'Click to re-check Kismet connection';
    kismetBadge.addEventListener('click', checkKismetNow);
  }
});

// ── Forced Kismet check (bypasses TTL cache on the server side) ────────────
async function checkKismetNow() {
  const badge = document.getElementById('badge-kismet');
  if (badge) badge.style.opacity = '0.5';
  try {
    const res = await fetch('/api/kismet/check', { method: 'POST' });
    const data = await res.json();
    updateBadge('badge-kismet', data.kismet_available);
    if (data.kismet_available) {
      showToast(`Kismet connected ✓ — ${data.datasource_count} datasource(s)`, 'success');
    } else {
      showToast(`Kismet not reachable. Start Kismet first: sudo kismet`, 'error');
    }
  } catch (e) {
    showToast('Could not reach server', 'error');
  } finally {
    if (badge) badge.style.opacity = '1';
  }
}

// ── System Status ─────────────────────────────────────────────────────────────
async function loadSystemStatus() {
  try {
    const res = await fetch('/api/status');
    const data = await res.json();
    AppState.systemStatus = data;

    // Tool badges
    //updateBadge('badge-kismet', data.kismet_available);
    updateBadge('badge-aircrack', data.aircrack_available);
    document.getElementById('badge-iface-name').textContent = data.interface || 'No Interface';
    updateBadge('badge-interface', !!data.interface);

    // Populate interface select
    const sel = document.getElementById('scan-interface');
    sel.innerHTML = '<option value="auto">Auto Detect</option>';
    (data.interfaces || []).forEach(iface => {
      const opt = document.createElement('option');
      opt.value = iface;
      opt.textContent = iface;
      sel.appendChild(opt);
    });
  } catch (e) {
    console.warn('Status load failed', e);
  }
}

function updateBadge(id, online) {
  const el = document.getElementById(id);
  if (!el) return;
  const dot = el.querySelector('.badge-dot');
  dot.className = 'badge-dot ' + (online ? 'badge-online' : 'badge-offline');
}

// ── Dashboard Update ──────────────────────────────────────────────────────────
function updateDashboard() {
  const env = AppState.environment;
  const nets = AppState.networks;
  if (!nets.length) return;

  // Stats
  document.getElementById('stat-total').textContent = env.total || nets.length;
  const rd = env.risk_distribution || {};
  document.getElementById('stat-critical').textContent = (rd.CRITICAL || 0) + (rd.HIGH || 0);
  document.getElementById('stat-open').textContent = env.open_networks || 0;
  const avgScore = env.average_risk_score || 0;
  document.getElementById('stat-risk').textContent = avgScore.toFixed(0);

  document.getElementById('dashboard-empty').style.display = 'none';
  document.getElementById('dashboard-charts').style.display = 'grid';

  // Render charts
  renderEncryptionChart(env.encryption_distribution || {});
  renderRiskChart(env.risk_distribution || {});
  renderSignalChart(nets);
}

// ── Modal ─────────────────────────────────────────────────────────────────────
function openModal(network, assessment) {
  document.getElementById('modal-backdrop').classList.add('open');
  document.getElementById('network-modal').classList.add('open');
  document.getElementById('modal-title').textContent = network.ssid || '<Hidden>';
  document.getElementById('modal-body').innerHTML = buildModalContent(network, assessment);
}

function closeModal() {
  document.getElementById('modal-backdrop').classList.remove('open');
  document.getElementById('network-modal').classList.remove('open');
}

function buildModalContent(net, assessment) {
  const riskLevel = assessment?.risk_level || 'UNKNOWN';
  const riskScore = assessment?.risk_score || 0;
  const vulns = assessment?.vulnerabilities || [];
  const recs = assessment?.recommendations || [];
  const riskColors = { CRITICAL: '#ff2442', HIGH: '#ff7733', MEDIUM: '#ffd93d', LOW: '#44e88a', SAFE: '#00d4ff', UNKNOWN: '#5a7490' };

  let html = `
    <div style="display:flex;align-items:center;gap:14px;margin-bottom:20px;padding:16px;background:var(--bg-3);border-radius:10px">
      <div>
        <div style="font-size:1.4rem;font-weight:900;color:${riskColors[riskLevel]}">${riskScore}<span style="font-size:0.75rem;color:var(--text-3)">/100</span></div>
        <div style="font-size:0.72rem;color:var(--text-3);text-transform:uppercase;letter-spacing:0.5px">Risk Score</div>
      </div>
      <div style="flex:1">
        <span class="risk-badge risk-${riskLevel}" style="font-size:0.78rem">${riskLevel}</span>
        <div style="font-size:0.82rem;color:var(--text-2);margin-top:8px;line-height:1.5">${assessment?.summary || ''}</div>
      </div>
    </div>
    <div class="modal-net-info">
      ${infoItem('SSID', net.ssid || '<Hidden>')}
      ${infoItem('BSSID', net.bssid || '—')}
      ${infoItem('Encryption', net.encryption || '—')}
      ${infoItem('Auth Type', net.auth_type || '—')}
      ${infoItem('Channel', net.channel || '—')}
      ${infoItem('Band', net.band || '—')}
      ${infoItem('Signal', `${net.signal_strength || '—'} dBm`)}
      ${infoItem('Signal %', `${net.signal_percent || 0}%`)}
      ${infoItem('WPS', net.wps_enabled ? '<span style="color:var(--danger)">Enabled ⚠️</span>' : '<span style="color:var(--success)">Disabled</span>')}
      ${infoItem('Hidden SSID', net.hidden ? 'Yes' : 'No')}
      ${infoItem('Vendor', net.vendor || 'Unknown')}
      ${infoItem('Max Rate', net.max_rate ? net.max_rate + ' Mbps' : '—')}
    </div>`;

  if (vulns.length) {
    html += `<h4 style="margin:20px 0 12px;font-size:0.95rem">Vulnerabilities Found</h4><div class="vuln-list">`;
    vulns.forEach(v => {
      html += `<div class="vuln-item">
        <div class="vuln-header">
          <span class="vuln-sev sev-${v.severity}">${v.severity}</span>
          <span class="vuln-title">${v.title}</span>
          ${v.cvss_score > 0 ? `<span style="margin-left:auto;font-size:0.7rem;color:var(--text-3)">CVSS: ${v.cvss_score}</span>` : ''}
        </div>
        <div class="vuln-desc">${v.description}</div>
        <div class="vuln-rec">💡 ${v.recommendation}</div>
      </div>`;
    });
    html += `</div>`;
  }

  if (recs.length) {
    html += `<h4 style="margin:20px 0 12px;font-size:0.95rem">Recommendations</h4><div class="recs-list">`;
    recs.forEach((r, i) => {
      html += `<div class="rec-item"><span class="rec-num">${i + 1}.</span><span>${r}</span></div>`;
    });
    html += `</div>`;
  }

  return html;
}

function infoItem(label, value) {
  return `<div class="modal-info-item"><div class="modal-info-label">${label}</div><div class="modal-info-value">${value}</div></div>`;
}

// ── Toast ─────────────────────────────────────────────────────────────────────
function showToast(msg, type = 'info') {
  const icons = { success: '✓', error: '✗', info: 'ℹ' };
  const container = document.getElementById('toast-container');
  const toast = document.createElement('div');
  toast.className = `toast ${type}`;
  toast.innerHTML = `<span style="font-weight:700">${icons[type] || '·'}</span><span>${msg}</span>`;
  container.appendChild(toast);
  setTimeout(() => toast.remove(), 4200);
}

// ── History Loader ─────────────────────────────────────────────────────────────
async function loadHistory() {
  const el = document.getElementById('history-list');
  if (!el) return;
  try {
    const res = await fetch('/api/history');
    const data = await res.json();
    const history = data.history || [];
    if (!history.length) {
      el.innerHTML = '<div class="empty-state"><h3>No Scan History</h3><p>Previous scans will appear here after you run your first scan.</p></div>';
      return;
    }
    el.innerHTML = history.map(h => `
      <div class="history-item" onclick="loadHistoryScan(${h.id})">
        <div class="history-icon">
          <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
            <circle cx="11" cy="11" r="8"/><path d="m21 21-4.35-4.35"/>
          </svg>
        </div>
        <div class="history-info">
          <div class="history-time">${h.timestamp_formatted || 'Unknown'}</div>
          <div class="history-meta">${h.interface || 'auto'} · ${h.method || 'auto'} · ${h.duration || 0}s duration</div>
        </div>
        <div class="history-count">${h.network_count}</div>
        <button class="history-del" onclick="event.stopPropagation();deleteHistory(${h.id})">Delete</button>
      </div>`).join('');
  } catch (e) {
    el.innerHTML = '<div class="empty-state"><h3>Failed to load history</h3></div>';
  }
}

async function loadHistoryScan(scanId) {
  try {
    const res = await fetch(`/api/history/${scanId}`);
    const scan = await res.json();
    AppState.networks = scan.networks || [];
    AppState.environment = scan.environment || {};
    AppState.scanId = scanId;
    renderAllNetworks(AppState.networks, AppState.environment);
    updateDashboard();
    switchTab('scan');
    showToast(`Loaded scan #${scanId} — ${AppState.networks.length} networks`, 'info');
  } catch (e) {
    showToast('Failed to load scan', 'error');
  }
}

async function deleteHistory(scanId) {
  if (!confirm('Delete this scan history?')) return;
  await fetch(`/api/history/${scanId}`, { method: 'DELETE' });
  loadHistory();
  showToast('Scan deleted', 'info');
}

// ── Utilities ─────────────────────────────────────────────────────────────────
function riskColor(level) {
  const map = { CRITICAL: '#ff2442', HIGH: '#ff7733', MEDIUM: '#ffd93d', LOW: '#44e88a', SAFE: '#00d4ff', UNKNOWN: '#5a7490' };
  return map[level] || '#5a7490';
}

function buildSignalBars(percent) {
  const bars = [20, 40, 60, 80, 100];
  return `<div class="signal-bars">${bars.map(t =>
    `<div class="sig-bar ${percent >= t ? 'active' : ''}" style="height:${t / 10 + 4}px"></div>`
  ).join('')}</div>`;
}

// Make functions global
window.switchTab = switchTab;
window.openModal = openModal;
window.closeModal = closeModal;
window.showToast = showToast;
window.loadHistory = loadHistory;
window.loadHistoryScan = loadHistoryScan;
window.deleteHistory = deleteHistory;
window.riskColor = riskColor;
window.buildSignalBars = buildSignalBars;
window.AppState = AppState;
