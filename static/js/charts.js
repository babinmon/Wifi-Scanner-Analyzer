/**
 * charts.js — Chart.js visualizations
 */

const chartInstances = {};

function destroyChart(id) {
    if (chartInstances[id]) {
        chartInstances[id].destroy();
        delete chartInstances[id];
    }
}

const chartDefaults = {
    responsive: true,
    maintainAspectRatio: false,
    plugins: {
        legend: {
            labels: {
                color: '#96afc4',
                font: { family: 'Inter', size: 11 },
                padding: 14,
                boxWidth: 12,
                boxHeight: 12,
            }
        },
        tooltip: {
            backgroundColor: 'rgba(10,14,26,0.95)',
            borderColor: 'rgba(0,212,255,0.2)',
            borderWidth: 1,
            titleColor: '#e8f0f8',
            bodyColor: '#96afc4',
            padding: 10,
            cornerRadius: 8,
        }
    }
};

// ── Encryption Doughnut ───────────────────────────────────────────────────────
function renderEncryptionChart(distribution) {
    destroyChart('encryption');
    const ctx = document.getElementById('chart-encryption');
    if (!ctx) return;

    const colorMap = {
        'WPA3': '#00d4ff', 'WPA2': '#44e88a', 'WPA': '#ffd93d',
        'WEP': '#ff7733', 'Open': '#ff2442', 'Unknown': '#5a7490'
    };

    const labels = Object.keys(distribution);
    const data = Object.values(distribution);
    const colors = labels.map(l => colorMap[l] || '#5a7490');
    const glowColors = colors.map(c => c + '80');

    chartInstances['encryption'] = new Chart(ctx, {
        type: 'doughnut',
        data: {
            labels,
            datasets: [{
                data,
                backgroundColor: glowColors,
                borderColor: colors,
                borderWidth: 2,
                hoverBackgroundColor: colors,
                hoverOffset: 8,
            }]
        },
        options: {
            ...chartDefaults,
            cutout: '68%',
            plugins: {
                ...chartDefaults.plugins,
                legend: { ...chartDefaults.plugins.legend, position: 'right' }
            }
        }
    });
}

// ── Risk Bar Chart ────────────────────────────────────────────────────────────
function renderRiskChart(distribution) {
    destroyChart('risk');
    const ctx = document.getElementById('chart-risk');
    if (!ctx) return;

    const labels = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'SAFE'];
    const data = labels.map(l => distribution[l] || 0);
    const colors = ['#ff2442', '#ff7733', '#ffd93d', '#44e88a', '#00d4ff'];
    const bgColors = colors.map(c => c + '30');

    chartInstances['risk'] = new Chart(ctx, {
        type: 'bar',
        data: {
            labels,
            datasets: [{
                label: 'Networks',
                data,
                backgroundColor: bgColors,
                borderColor: colors,
                borderWidth: 2,
                borderRadius: 6,
                borderSkipped: false,
            }]
        },
        options: {
            ...chartDefaults,
            indexAxis: 'y',
            scales: {
                x: {
                    grid: { color: 'rgba(0,212,255,0.05)', drawBorder: false },
                    ticks: { color: '#5a7490', font: { size: 10 } },
                    border: { display: false },
                },
                y: {
                    grid: { display: false },
                    ticks: { color: '#96afc4', font: { size: 10, weight: '600' } },
                    border: { display: false },
                }
            },
            plugins: {
                ...chartDefaults.plugins,
                legend: { display: false }
            }
        }
    });
}

// ── Signal Strength Bar Chart ─────────────────────────────────────────────────
function renderSignalChart(networks) {
    destroyChart('signal');
    const ctx = document.getElementById('chart-signal');
    if (!ctx) return;

    // Sort by signal desc, take top 15
    const sorted = [...networks].sort((a, b) => (b.signal_strength || -100) - (a.signal_strength || -100)).slice(0, 15);
    const labels = sorted.map(n => (n.ssid || n.bssid || '?').substring(0, 14));
    const data = sorted.map(n => n.signal_strength || -100);

    // Color by signal strength
    const colors = data.map(s => {
        if (s >= -50) return '#44e88a';
        if (s >= -65) return '#00d4ff';
        if (s >= -75) return '#ffd93d';
        return '#ff7733';
    });

    chartInstances['signal'] = new Chart(ctx, {
        type: 'bar',
        data: {
            labels,
            datasets: [{
                label: 'Signal (dBm)',
                data,
                backgroundColor: colors.map(c => c + '50'),
                borderColor: colors,
                borderWidth: 2,
                borderRadius: 6,
                borderSkipped: false,
            }]
        },
        options: {
            ...chartDefaults,
            scales: {
                x: {
                    grid: { display: false },
                    ticks: { color: '#5a7490', font: { size: 9 }, maxRotation: 35 },
                    border: { display: false },
                },
                y: {
                    min: -110, max: -20,
                    grid: { color: 'rgba(0,212,255,0.05)' },
                    ticks: {
                        color: '#5a7490', font: { size: 9 },
                        callback: v => v + ' dBm'
                    },
                    border: { display: false },
                }
            },
            plugins: {
                ...chartDefaults.plugins,
                legend: { display: false }
            }
        }
    });
}

// ── Risk Gauge (used in My Network) ──────────────────────────────────────────
function buildScoreRing(score, level) {
    const colors = { CRITICAL: '#ff2442', HIGH: '#ff7733', MEDIUM: '#ffd93d', LOW: '#44e88a', SAFE: '#00d4ff', UNKNOWN: '#5a7490' };
    const color = colors[level] || '#5a7490';
    const r = 54;
    const circ = 2 * Math.PI * r;
    const offset = circ - (score / 100) * circ;

    return `
    <div class="score-ring-wrap">
      <svg class="score-circle" width="130" height="130" viewBox="0 0 130 130">
        <circle cx="65" cy="65" r="${r}" fill="none" stroke="rgba(255,255,255,0.05)" stroke-width="10"/>
        <circle cx="65" cy="65" r="${r}" fill="none"
          stroke="${color}" stroke-width="10"
          stroke-linecap="round"
          stroke-dasharray="${circ}"
          stroke-dashoffset="${offset}"
          style="filter:drop-shadow(0 0 8px ${color})"
        />
      </svg>
      <div class="score-num" style="color:${color}">${score}</div>
    </div>
  `;
}

window.renderEncryptionChart = renderEncryptionChart;
window.renderRiskChart = renderRiskChart;
window.renderSignalChart = renderSignalChart;
window.buildScoreRing = buildScoreRing;
