/**
 * report.js — Report generation and viewer
 */

async function generateReport() {
    if (!AppState.networks.length) {
        showToast('No scan data. Run a scan first.', 'error');
        switchTab('scan');
        return;
    }

    const btn = document.getElementById('btn-gen-report');
    if (btn) {
        btn.disabled = true;
        btn.innerHTML = `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" style="animation:spin 0.8s linear infinite"><path d="M21 12a9 9 0 11-6.219-8.56"/></svg> Generating...`;
    }

    showToast('Generating security report...', 'info');

    try {
        const res = await fetch('/api/report/generate', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ scan_id: AppState.scanId })
        });

        if (!res.ok) {
            const err = await res.json();
            showToast(err.error || 'Report generation failed', 'error');
            return;
        }

        const data = await res.json();
        renderReportResult(data);
        switchTab('reports');
        showToast('Report generated successfully!', 'success');
    } catch (e) {
        showToast('Failed to generate report', 'error');
    } finally {
        if (btn) {
            btn.disabled = false;
            btn.innerHTML = `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/></svg> Generate Report`;
        }
    }
}

function renderReportResult(data) {
    const card = document.getElementById('report-result-card');
    const viewer = document.getElementById('report-viewer');
    if (!card) return;

    const report = data.json_report || {};
    const summary = report.summary || {};
    const env_risk = summary.environment_risk_level || 'UNKNOWN';
    const riskColors = { CRITICAL: '#ff2442', HIGH: '#ff7733', MEDIUM: '#ffd93d', LOW: '#44e88a', SAFE: '#00d4ff', UNKNOWN: '#5a7490' };
    const color = riskColors[env_risk] || '#5a7490';

    card.innerHTML = `
    <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:16px">
      <div>
        <h3 style="font-size:1rem;font-weight:700;margin-bottom:4px">Report Generated</h3>
        <div style="font-size:0.78rem;color:var(--text-3)">${report.generated_at || ''}</div>
      </div>
      <span class="risk-badge risk-${env_risk}" style="font-size:0.85rem">${env_risk}</span>
    </div>
    <div class="report-summary-grid">
      <div class="report-stat">
        <div class="report-stat-val">${summary.total_networks || 0}</div>
        <div class="report-stat-lbl">Networks</div>
      </div>
      <div class="report-stat" style="color:${color}">
        <div class="report-stat-val" style="color:${color}">${summary.average_risk_score?.toFixed(0) || 0}</div>
        <div class="report-stat-lbl">Avg Risk</div>
      </div>
      <div class="report-stat">
        <div class="report-stat-val" style="color:var(--danger)">${summary.open_networks || 0}</div>
        <div class="report-stat-lbl">Open</div>
      </div>
      <div class="report-stat">
        <div class="report-stat-val" style="color:var(--warning)">${summary.wep_networks || 0}</div>
        <div class="report-stat-lbl">WEP</div>
      </div>
    </div>
    <div class="report-dl-btns">
      ${data.pdf_url ? `<a href="${data.pdf_url}" class="btn-primary" download style="text-decoration:none">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>
        Download PDF
      </a>` : `<span style="font-size:0.8rem;color:var(--text-3)">PDF unavailable (install reportlab)</span>`}
      <a href="${data.json_url}" class="btn-secondary" download style="text-decoration:none">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>
        Download JSON
      </a>
    </div>`;
    card.style.display = 'block';

    // Render inline report viewer
    if (viewer && report) {
        viewer.style.display = 'block';
        viewer.innerHTML = buildReportViewer(report);
    }
}

function buildReportViewer(report) {
    const summary = report.summary || {};
    const assessments = report.assessments || [];
    const recs = report.recommendations || [];
    const riskColors = { CRITICAL: '#ff2442', HIGH: '#ff7733', MEDIUM: '#ffd93d', LOW: '#44e88a', SAFE: '#00d4ff', UNKNOWN: '#5a7490' };

    const sortedAssessments = [...assessments].sort((a, b) => b.risk_score - a.risk_score);

    return `
    <div class="glass-card" style="padding:24px;margin-top:20px">
      <h2 style="font-size:1.3rem;font-weight:800;margin-bottom:6px">WiFi Security Assessment Report</h2>
      <div style="font-size:0.82rem;color:var(--text-3);margin-bottom:24px">Generated: ${report.generated_at || ''}</div>

      <div style="display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-bottom:28px">
        ${[
            { label: 'Total Networks', val: summary.total_networks || 0, color: 'var(--primary)' },
            { label: 'Env Risk Level', val: summary.environment_risk_level || '—', color: riskColors[summary.environment_risk_level] || '#5a7490' },
            { label: 'Avg Risk Score', val: (summary.average_risk_score || 0).toFixed(1) + '/100', color: 'var(--text-1)' },
            { label: 'Open Networks', val: summary.open_networks || 0, color: 'var(--danger)' },
        ].map(s => `
          <div style="background:var(--bg-2);border-radius:10px;padding:14px;text-align:center">
            <div style="font-size:1.4rem;font-weight:800;color:${s.color}">${s.val}</div>
            <div style="font-size:0.72rem;color:var(--text-3);text-transform:uppercase;letter-spacing:0.5px;margin-top:3px">${s.label}</div>
          </div>`).join('')}
      </div>

      <h3 style="font-size:1rem;font-weight:700;margin-bottom:16px;border-bottom:1px solid var(--border);padding-bottom:10px">Network Assessments</h3>
      <div style="display:flex;flex-direction:column;gap:10px;margin-bottom:24px">
        ${sortedAssessments.map(a => {
            const color = riskColors[a.risk_level] || '#5a7490';
            const vulns = a.vulnerabilities || [];
            const critCount = vulns.filter(v => v.severity === 'CRITICAL').length;
            const highCount = vulns.filter(v => v.severity === 'HIGH').length;
            return `
            <div style="background:var(--bg-2);border-radius:10px;padding:14px;border-left:3px solid ${color}">
              <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:8px">
                <div>
                  <div style="font-weight:700">${a.ssid || '<Hidden>'}</div>
                  <div style="font-size:0.75rem;color:var(--text-3);font-family:'JetBrains Mono',monospace">${a.bssid}</div>
                </div>
                <div style="text-align:right">
                  <div style="font-size:1.4rem;font-weight:900;color:${color}">${a.risk_score}</div>
                  <span class="risk-badge risk-${a.risk_level}" style="font-size:0.7rem">${a.risk_level}</span>
                </div>
              </div>
              <div style="font-size:0.82rem;color:var(--text-2);line-height:1.5;margin-bottom:8px">${a.summary || ''}</div>
              ${critCount || highCount ? `
                <div style="display:flex;gap:8px">
                  ${critCount ? `<span class="threat-tag">${critCount} Critical</span>` : ''}
                  ${highCount ? `<span class="threat-tag warn">${highCount} High</span>` : ''}
                </div>` : ''}
            </div>`;
        }).join('')}
      </div>

      ${recs.length ? `
        <h3 style="font-size:1rem;font-weight:700;margin-bottom:12px;border-bottom:1px solid var(--border);padding-bottom:10px">Global Recommendations</h3>
        <div class="recs-list">
          ${recs.map((r, i) => `<div class="rec-item"><span class="rec-num">${i + 1}.</span><span>${r}</span></div>`).join('')}
        </div>` : ''}
    </div>`;
}

window.generateReport = generateReport;
