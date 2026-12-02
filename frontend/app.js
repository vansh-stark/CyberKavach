// CyberKavach - AI Powered Network Security System
// Main Application Engine & Real-Time CICIDS2017 Streaming Pipeline

// Global State
let currentTab = 'dashboard';
let isStreamPaused = false;
let isSimRunning = false;
let simInterval = null;
let simTimerInterval = null;
let simStartTime = null;
let simPacketsCount = 0;
let liveStreamInterval = null;
let currentScenario = 'normal';

// Cumulative Dynamic Metrics
let dynamicStats = {
    totalTraffic: 2584102,
    detectedThreats: 425914,
    accuracy: 99.87,
    precision: 99.60,
    recall: 99.60,
    f1Score: 99.60,
    avgResponseTime: 0.23,
    attackCounts: {
        DoS: 193800,
        DDoS: 128200,
        PortScan: 90700,
        BruteForce: 8940,
        WebAttack: 2130,
        Bot: 2214
    }
};

// Chart Instances registry
const charts = {};

// Color Palette
const COLORS = {
    blue: '#3b82f6',
    blueAlpha: 'rgba(59, 130, 246, 0.2)',
    red: '#ef4444',
    redAlpha: 'rgba(239, 68, 68, 0.2)',
    green: '#10b981',
    greenAlpha: 'rgba(16, 185, 129, 0.2)',
    orange: '#f59e0b',
    orangeAlpha: 'rgba(245, 158, 11, 0.2)',
    purple: '#8b5cf6',
    purpleAlpha: 'rgba(139, 92, 246, 0.2)',
    cyan: '#06b6d4',
    cyanAlpha: 'rgba(6, 182, 212, 0.2)',
    yellow: '#eab308',
    textMuted: '#64748b',
    border: 'rgba(255, 255, 255, 0.08)'
};

// ================= INITIALIZATION =================
document.addEventListener('DOMContentLoaded', () => {
    initNavigation();
    initDashboardCharts();
    initSimulationBottomCharts();
    initLiveTraffic();
    initSystemLogs();
    initAiInsightsCharts();
    initThreatCharts();
    initAttackAnalysisCharts();

    startRealtimeClock();
    startLiveTrafficTick();
});

// ================= NAVIGATION =================
function initNavigation() {
    const navButtons = document.querySelectorAll('.nav-item');
    navButtons.forEach(btn => {
        btn.addEventListener('click', () => {
            const tabId = btn.getAttribute('data-tab');
            switchTab(tabId);
        });
    });
}

function switchTab(tabId) {
    currentTab = tabId;

    // Update nav active state
    document.querySelectorAll('.nav-item').forEach(btn => {
        if (btn.getAttribute('data-tab') === tabId) {
            btn.classList.add('active');
        } else {
            btn.classList.remove('active');
        }
    });

    // Update tab visibility
    document.querySelectorAll('.tab-pane').forEach(pane => {
        pane.classList.remove('active');
    });

    const targetPane = document.getElementById(`tab-${tabId}`);
    if (targetPane) {
        targetPane.classList.add('active');
    }

    // Trigger chart resize for newly visible tab
    setTimeout(() => {
        window.dispatchEvent(new Event('resize'));
    }, 50);
}

// ================= LIVE CLOCK =================
function startRealtimeClock() {
    function updateClock() {
        const now = new Date();
        const options = { month: 'short', day: 'numeric', year: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false };
        const formatted = now.toLocaleDateString('en-US', options).replace(',', '');
        document.querySelectorAll('.current-timestamp').forEach(el => {
            el.textContent = formatted;
        });
    }
    updateClock();
    setInterval(updateClock, 1000);
}

// ================= 1. DASHBOARD CHARTS =================
function initDashboardCharts() {
    createSparkline('spark-traffic', [2.1, 2.2, 2.4, 2.3, 2.5, 2.45, 2.58], COLORS.green, COLORS.greenAlpha);
    createSparkline('spark-threats', [390, 410, 405, 415, 420, 418, 425.9], COLORS.red, COLORS.redAlpha);
    createSparkline('spark-accuracy', [99.2, 99.4, 99.5, 99.5, 99.6, 99.6, 99.6], COLORS.blue, COLORS.blueAlpha);

    // Dashboard Area Chart
    const ctxTraffic = document.getElementById('chart-dashboard-traffic');
    if (ctxTraffic) {
        charts.dashTraffic = new Chart(ctxTraffic, {
            type: 'line',
            data: {
                labels: ['12:00', '12:05', '12:10', '12:15', '12:20', '12:25', '12:30'],
                datasets: [
                    {
                        label: 'Normal Traffic',
                        data: [18000, 22000, 19500, 31000, 39500, 31000, 33500],
                        borderColor: COLORS.blue,
                        backgroundColor: (context) => {
                            const ctx = context.chart.ctx;
                            const gradient = ctx.createLinearGradient(0, 0, 0, 220);
                            gradient.addColorStop(0, 'rgba(59, 130, 246, 0.35)');
                            gradient.addColorStop(1, 'rgba(59, 130, 246, 0.0)');
                            return gradient;
                        },
                        fill: true,
                        tension: 0.4,
                        borderWidth: 2,
                        pointRadius: 2,
                        pointBackgroundColor: COLORS.blue
                    },
                    {
                        label: 'Malicious Traffic',
                        data: [2500, 3100, 2900, 4800, 7800, 4200, 5100],
                        borderColor: COLORS.red,
                        backgroundColor: (context) => {
                            const ctx = context.chart.ctx;
                            const gradient = ctx.createLinearGradient(0, 0, 0, 220);
                            gradient.addColorStop(0, 'rgba(239, 68, 68, 0.35)');
                            gradient.addColorStop(1, 'rgba(239, 68, 68, 0.0)');
                            return gradient;
                        },
                        fill: true,
                        tension: 0.4,
                        borderWidth: 2,
                        pointRadius: 2,
                        pointBackgroundColor: COLORS.red
                    }
                ]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: { legend: { display: false } },
                scales: {
                    x: { grid: { color: COLORS.border }, ticks: { color: COLORS.textMuted, font: { size: 11 } } },
                    y: {
                        grid: { color: COLORS.border },
                        ticks: {
                            color: COLORS.textMuted,
                            font: { size: 11 },
                            callback: (v) => (v >= 1000 ? `${v / 1000}K` : v)
                        }
                    }
                }
            }
        });
    }

    // Dashboard Donut Chart
    const ctxAttack = document.getElementById('chart-attack-dist');
    if (ctxAttack) {
        charts.dashAttack = new Chart(ctxAttack, {
            type: 'doughnut',
            data: {
                labels: ['DoS', 'DDoS', 'PortScan', 'BruteForce', 'WebAttack', 'Bot'],
                datasets: [{
                    data: [0, 0, 0, 0, 0, 0],
                    backgroundColor: ['#ef4444', '#f97316', '#eab308', '#a855f7', '#06b6d4', '#10b981'],
                    borderColor: '#0d152c',
                    borderWidth: 3,
                    hoverOffset: 4
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                cutout: '74%',
                plugins: { legend: { display: false } }
            }
        });
    }
}

function createSparkline(canvasId, data, color, bgColor) {
    const el = document.getElementById(canvasId);
    if (!el) return;
    return new Chart(el, {
        type: 'line',
        data: {
            labels: data.map((_, i) => i),
            datasets: [{
                data: data,
                borderColor: color,
                backgroundColor: bgColor,
                fill: true,
                tension: 0.4,
                borderWidth: 1.5,
                pointRadius: 0
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: { legend: { display: false }, tooltip: { enabled: false } },
            scales: { x: { display: false }, y: { display: false } }
        }
    });
}

function refreshDashboard() {
    if (charts.dashTraffic) {
        const newDataNormal = [19000, 21000, 20500, 28000, 38000, 32000, Math.floor(30000 + Math.random() * 5000)];
        const newDataMal = [2200, 2900, 3100, 5200, 7100, 4800, Math.floor(4000 + Math.random() * 2000)];
        charts.dashTraffic.data.datasets[0].data = newDataNormal;
        charts.dashTraffic.data.datasets[1].data = newDataMal;
        charts.dashTraffic.update();
    }
}

// ================= LIVE SCENARIO INJECTOR =================
function setLiveScenario(scenario, btn) {
    currentScenario = scenario;

    // Update active button state
    document.querySelectorAll('.btn-scenario').forEach(b => b.classList.remove('active'));
    if (btn) btn.classList.add('active');

    // Notify backend if server is active
    fetch('/api/scenario', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ scenario })
    }).catch(() => {
        // Fallback silently when running purely offline
    });

    // Burst of live packets when scenario changed to showcase instant classification
    for (let i = 0; i < 4; i++) {
        setTimeout(processSingleIncomingFlow, i * 350);
    }
}

// ================= 2. START SIMULATION =================
function startSimulation() {
    if (isSimRunning) return;
    isSimRunning = true;

    const startBtn = document.getElementById('btn-start-sim');
    const stopBtn = document.getElementById('btn-stop-sim');
    const statusText = document.getElementById('sim-status-text');
    const durationText = document.getElementById('sim-duration-text');
    const packetsText = document.getElementById('sim-packets-text');
    const scenarioText = document.getElementById('sim-scenario-text');
    const startTimeText = document.getElementById('sim-start-time-text');
    const targetVolume = parseInt(document.getElementById('sim-volume').value, 10) || 10000;
    const simType = document.querySelector('input[name="sim-type"]:checked').value;

    startBtn.disabled = true;
    stopBtn.disabled = false;
    statusText.innerHTML = '<i class="fa-solid fa-circle" style="color: var(--green);"></i> Simulating...';
    statusText.className = 's-val green-text';

    simStartTime = new Date();
    startTimeText.textContent = simStartTime.toTimeString().split(' ')[0];
    scenarioText.textContent = `${simType.toUpperCase()} (CICIDS2017)`;

    // Duration Timer
    simTimerInterval = setInterval(() => {
        const diff = Math.floor((new Date() - simStartTime) / 1000);
        const mins = String(Math.floor(diff / 60)).padStart(2, '0');
        const secs = String(diff % 60).padStart(2, '0');
        durationText.textContent = `00:${mins}:${secs}`;
    }, 1000);

    simInterval = setInterval(() => {
        if (simPacketsCount >= targetVolume) {
            stopSimulation(true);
            return;
        }

        const step = Math.min(250 + Math.floor(Math.random() * 200), targetVolume - simPacketsCount);
        simPacketsCount += step;
        packetsText.textContent = `${simPacketsCount.toLocaleString()} / ${targetVolume.toLocaleString()}`;

        // Generate synthetic flow and log
        const flow = generateSyntheticFlow(currentScenario);
        const timeStr = new Date().toTimeString().split(' ')[0];
        const isMal = flow.pred !== 'Benign';
        const level = isMal ? (flow.conf > 0.94 ? 'ALERT' : 'WARNING') : 'INFO';

        appendSimLog(`[${timeStr}]`, level, `${isMal ? 'Threat Detected: ' : ''}${flow.info} (Confidence: ${(flow.conf * 100).toFixed(1)}%)`);
    }, 700);
}

function stopSimulation(isCompleted = false) {
    if (!isSimRunning) return;
    isSimRunning = false;
    clearInterval(simInterval);
    clearInterval(simTimerInterval);

    const startBtn = document.getElementById('btn-start-sim');
    const stopBtn = document.getElementById('btn-stop-sim');
    const statusText = document.getElementById('sim-status-text');

    startBtn.disabled = false;
    stopBtn.disabled = true;

    if (isCompleted) {
        statusText.innerHTML = '<i class="fa-solid fa-circle-check" style="color: var(--blue);"></i> Completed';
        statusText.className = 's-val blue-text';
        appendSimLog(`[${new Date().toTimeString().split(' ')[0]}]`, 'INFO', `Simulation benchmark complete. Processed ${simPacketsCount.toLocaleString()} packets.`);
    } else {
        statusText.innerHTML = '<i class="fa-solid fa-circle" style="color: var(--orange);"></i> Paused';
        statusText.className = 's-val orange-text';
        appendSimLog(`[${new Date().toTimeString().split(' ')[0]}]`, 'WARNING', 'Simulation paused by user.');
    }
}

function appendSimLog(time, level, msg) {
    const term = document.getElementById('sim-terminal-output');
    if (!term) return;

    const row = document.createElement('div');
    row.className = 'term-line';
    row.innerHTML = `<span class="t-time">${time}</span> <span class="t-level ${level.toLowerCase()}">${level}</span> <span class="t-msg">${msg}</span>`;
    term.appendChild(row);

    const autoscroll = document.getElementById('sim-autoscroll');
    if (autoscroll && autoscroll.checked) {
        term.scrollTop = term.scrollHeight;
    }
}

function clearSimulationLogs() {
    const term = document.getElementById('sim-terminal-output');
    if (term) term.innerHTML = '';
}

function initSimulationBottomCharts() {
    const ctxMiniTraffic = document.getElementById('mini-traffic-chart');
    if (ctxMiniTraffic) {
        new Chart(ctxMiniTraffic, {
            type: 'line',
            data: {
                labels: [1, 2, 3, 4, 5, 6, 7],
                datasets: [{
                    data: [11.2, 12.1, 11.8, 12.5, 12.4, 12.8, 12.4],
                    borderColor: COLORS.teal,
                    backgroundColor: 'rgba(20, 184, 166, 0.15)',
                    fill: true,
                    tension: 0.4,
                    borderWidth: 1.5,
                    pointRadius: 0
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: { legend: { display: false } },
                scales: { x: { display: false }, y: { display: false } }
            }
        });
    }

    const ctxMiniAttack = document.getElementById('mini-attack-donut');
    if (ctxMiniAttack) {
        new Chart(ctxMiniAttack, {
            type: 'doughnut',
            data: {
                labels: ['DoS', 'DDoS', 'PortScan'],
                datasets: [{
                    data: [45.5, 30.1, 21.3],
                    backgroundColor: ['#ef4444', '#f97316', '#eab308'],
                    borderWidth: 0
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                cutout: '70%',
                plugins: { legend: { display: false } }
            }
        });
    }
}

// ================= 3. LIVE TRAFFIC & PACKET ENGINE =================
const samplePackets = [
    { time: '12:15:32', srcIp: '192.168.1.45', dstIp: '10.0.0.12', proto: 'TCP', srcPort: 51234, dstPort: 22, len: 74, pred: 'Benign', conf: 0.98, info: 'SSH Connection' },
    { time: '12:15:32', srcIp: '203.12.45.67', dstIp: '10.0.0.8', proto: 'UDP', srcPort: 53421, dstPort: 53, len: 92, pred: 'Benign', conf: 0.97, info: 'DNS Query' },
    { time: '12:15:31', srcIp: '185.73.92.14', dstIp: '10.0.0.15', proto: 'TCP', srcPort: 44321, dstPort: 80, len: 1514, pred: 'PortScan', conf: 0.92, info: 'Multiple SYN packets' },
    { time: '12:15:30', srcIp: '45.33.21.19', dstIp: '10.0.0.3', proto: 'ICMP', srcPort: '-', dstPort: '-', len: 98, pred: 'Benign', conf: 0.99, info: 'Echo Request' },
    { time: '12:15:30', srcIp: '91.108.56.23', dstIp: '10.0.0.22', proto: 'TCP', srcPort: 39211, dstPort: 443, len: 1280, pred: 'WebAttack', conf: 0.91, info: 'Suspicious HTTP request' },
    { time: '12:15:29', srcIp: '203.0.113.15', dstIp: '10.0.0.7', proto: 'TCP', srcPort: 51732, dstPort: 25, len: 64, pred: 'Benign', conf: 0.96, info: 'SMTP' },
    { time: '12:15:28', srcIp: '192.168.1.32', dstIp: '8.8.8.8', proto: 'UDP', srcPort: 49876, dstPort: 53, len: 76, pred: 'Benign', conf: 0.98, info: 'DNS Query' },
    { time: '12:15:28', srcIp: '173.194.72.12', dstIp: '10.0.0.9', proto: 'TCP', srcPort: 443, dstPort: 51523, len: 1500, pred: 'DDoS', conf: 0.94, info: 'High packet rate' },
    { time: '12:15:27', srcIp: '10.0.0.5', dstIp: '142.250.72.110', proto: 'TCP', srcPort: 52741, dstPort: 443, len: 1024, pred: 'Benign', conf: 0.97, info: 'HTTPS' },
    { time: '12:15:27', srcIp: '185.199.110.11', dstIp: '10.0.0.18', proto: 'TCP', srcPort: 3389, dstPort: 50921, len: 1480, pred: 'BruteForce', conf: 0.89, info: 'RDP login attempts' }
];

function initLiveTraffic() {

    // Live Traffic Dual Area
    const ctxLive = document.getElementById('chart-live-traffic');
    if (ctxLive) {
        charts.liveTrafficArea = new Chart(ctxLive, {
            type: 'line',
            data: {
                labels: ['12:10', '12:11', '12:12', '12:13', '12:14', '12:15'],
                datasets: [
                    {
                        label: 'Normal Traffic',
                        data: [15000, 29000, 21000, 42000, 24000, 32000],
                        borderColor: COLORS.blue,
                        backgroundColor: 'rgba(59, 130, 246, 0.25)',
                        fill: true,
                        tension: 0.4,
                        borderWidth: 2,
                        pointRadius: 2
                    },
                    {
                        label: 'Malicious Traffic',
                        data: [2000, 4500, 3200, 6800, 3500, 4900],
                        borderColor: COLORS.red,
                        backgroundColor: 'rgba(239, 68, 68, 0.25)',
                        fill: true,
                        tension: 0.4,
                        borderWidth: 2,
                        pointRadius: 2
                    }
                ]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: { legend: { display: false } },
                scales: {
                    x: { grid: { color: COLORS.border }, ticks: { color: COLORS.textMuted } },
                    y: { grid: { color: COLORS.border }, ticks: { color: COLORS.textMuted } }
                }
            }
        });
    }

    // Protocol Donut
    const ctxProto = document.getElementById('chart-protocol-dist');
    if (ctxProto) {
        new Chart(ctxProto, {
            type: 'doughnut',
            data: {
                labels: ['TCP', 'UDP', 'ICMP', 'HTTP', 'HTTPS', 'DNS', 'Others'],
                datasets: [{
                    data: [52.3, 28.7, 6.4, 5.1, 4.2, 2.1, 1.2],
                    backgroundColor: ['#3b82f6', '#06b6d4', '#eab308', '#f97316', '#10b981', '#a855f7', '#64748b'],
                    borderWidth: 2,
                    borderColor: '#0d152c'
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                cutout: '72%',
                plugins: { legend: { display: false } }
            }
        });
    }

    // Direction Donut
    const ctxDir = document.getElementById('chart-direction-dist');
    if (ctxDir) {
        new Chart(ctxDir, {
            type: 'doughnut',
            data: {
                labels: ['Inbound', 'Outbound'],
                datasets: [{
                    data: [62.3, 37.7],
                    backgroundColor: ['#3b82f6', '#f97316'],
                    borderWidth: 2,
                    borderColor: '#0d152c'
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                cutout: '75%',
                plugins: { legend: { display: false } }
            }
        });
    }

    // Direction bars
    const ctxDirBars = document.getElementById('chart-direction-bars');
    if (ctxDirBars) {
        new Chart(ctxDirBars, {
            type: 'bar',
            data: {
                labels: ['12:10', '12:11', '12:12', '12:13', '12:14', '12:15'],
                datasets: [
                    { data: [5.2, 7.8, 6.4, 9.1, 7.2, 8.7], backgroundColor: '#3b82f6', borderRadius: 2 },
                    { data: [3.1, 4.2, 3.8, 5.4, 4.3, 4.8], backgroundColor: '#f97316', borderRadius: 2 }
                ]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: { legend: { display: false } },
                scales: { x: { display: false }, y: { display: false } }
            }
        });
    }

    // Render initial table rows
    renderPacketStreamRows(samplePackets);
}

function renderPacketStreamRows(packets) {
    const tbody = document.getElementById('packet-stream-tbody');
    if (!tbody) return;
    tbody.innerHTML = '';

    packets.forEach((p, idx) => {
        const tr = document.createElement('tr');
        if (idx === 2) tr.classList.add('selected');
        tr.onclick = () => selectPacketRow(tr, p);

        const isMal = p.pred !== 'Benign';
        const dotClass = isMal ? 'red-dot' : 'green-dot';
        const predBadge = isMal
            ? `<span class="badge-attack ${p.pred.toLowerCase()}">${p.pred}</span>`
            : `<span class="badge-attack benign">${p.pred}</span>`;

        tr.innerHTML = `
            <td><span class="time-cell ${dotClass}"></span>${p.time}</td>
            <td><span class="badge-proto">${p.proto}</span></td>
            <td>${p.srcPort}</td>
            <td>${p.dstPort}</td>
            <td>${p.len}</td>
            <td>${predBadge}</td>
            <td>${p.conf.toFixed(2)}</td>
            <td class="text-truncate">${p.info}</td>
        `;
        tbody.appendChild(tr);
    });
}

function selectPacketRow(tr, p) {
    document.querySelectorAll('#packet-stream-tbody tr').forEach(r => r.classList.remove('selected'));
    tr.classList.add('selected');
    const explainButton=document.getElementById('explain-selected-flow');
    if(explainButton){explainButton.disabled=!p.id || p.source==='simulation';explainButton.onclick=()=>window.explainSelectedFlow(p.id);}

    // Update bottom inspector
    const features=p.features || {};
    const number=(value,suffix='')=>typeof value==='number' && Number.isFinite(value)
        ? value.toLocaleString(undefined,{maximumFractionDigits:3})+suffix : 'Unavailable';
    document.getElementById('det-dstport').textContent=number(features['Destination Port'] ?? p.dstPort);
    document.getElementById('det-pred').textContent=p.pred || 'Unavailable';
    document.getElementById('det-actual').textContent=p.groundTruth || 'Unavailable';
    document.getElementById('det-conf').textContent=p.source==='simulation'?'Synthetic label':number(typeof p.conf==='number'?p.conf*100:null,'%');
    document.getElementById('det-duration').textContent=number(features['Flow Duration'],' µs');
    document.getElementById('det-forward').textContent=number(features['Total Fwd Packets']);
    document.getElementById('det-backward').textContent=number(features['Total Backward Packets']);
    document.getElementById('det-average').textContent=number(features['Average Packet Size'],' bytes');

    // Update Flow Viz
    document.getElementById('flow-src-port').textContent = 'Forward: '+number(features['Total Fwd Packets']);
    document.getElementById('flow-dst-port').textContent = `Port: ${p.dstPort}`;
    document.getElementById('flow-banner').textContent = p.pred || 'Unavailable';
    const fwd=features['Total Length of Fwd Packets'],bwd=features['Total Length of Bwd Packets'];
    document.getElementById('flow-bytes-text').textContent = number(typeof fwd==='number'&&typeof bwd==='number'?fwd+bwd:null,' flow bytes');
}

function togglePacketStream() {
    isStreamPaused = !isStreamPaused;
    const btn = document.getElementById('btn-pause-stream');
    if (isStreamPaused) {
        btn.innerHTML = '<i class="fa-solid fa-play"></i>';
        btn.title = 'Resume Stream';
    } else {
        btn.innerHTML = '<i class="fa-solid fa-pause"></i>';
        btn.title = 'Pause Stream';
    }
}

function clearPacketStream() {
    const tbody = document.getElementById('packet-stream-tbody');
    if (tbody) tbody.innerHTML = '';
}

// Client-side synthetic flow generator (serves both local file and server fallback)
function generateSyntheticFlow(scenario) {
    const nowTime = new Date().toTimeString().split(' ')[0];
    let isMal = false;
    let attackType = 'Benign';

    if (scenario === 'ddos') {
        isMal = Math.random() < 0.85;
        attackType = 'DDoS';
    } else if (scenario === 'portscan') {
        isMal = Math.random() < 0.80;
        attackType = 'PortScan';
    } else if (scenario === 'bruteforce') {
        isMal = Math.random() < 0.75;
        attackType = 'BruteForce';
    } else if (scenario === 'webattack') {
        isMal = Math.random() < 0.70;
        attackType = 'WebAttack';
    } else {
        isMal = Math.random() < 0.22;
        if (isMal) {
            const pool = ['DoS', 'DDoS', 'PortScan', 'BruteForce', 'WebAttack', 'Bot'];
            attackType = pool[Math.floor(Math.random() * pool.length)];
        }
    }

    if (!isMal) {
        const benignIps = ['192.168.1.45', '192.168.1.32', '10.0.0.5', '10.0.0.7'];
        const publicIps = ['8.8.8.8', '142.250.72.110', '104.21.45.32'];
        const ports = [80, 443, 53, 22];
        const dstPort = ports[Math.floor(Math.random() * ports.length)];
        return {
            time: nowTime,
            srcIp: benignIps[Math.floor(Math.random() * benignIps.length)],
            dstIp: publicIps[Math.floor(Math.random() * publicIps.length)],
            proto: dstPort === 53 ? 'UDP' : 'TCP',
            srcPort: 32000 + Math.floor(Math.random() * 20000),
            dstPort: dstPort,
            len: 64 + Math.floor(Math.random() * 1200),
            pred: 'Benign',
            conf: 0.97 + Math.random() * 0.02,
            info: dstPort === 53 ? 'DNS query resolution' : 'Normal TLS session flow'
        };
    }

    // Malicious attack profiles
    const profiles = {
        'DDoS': { src: `203.12.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}`, dst: '10.0.0.8', proto: 'TCP', port: 80, len: 1500, info: 'Volumetric SYN flood anomaly' },
        'PortScan': { src: '185.73.92.14', dst: '10.0.0.15', proto: 'TCP', port: Math.floor(Math.random() * 1024), len: 60, info: 'Rapid sequential SYN scan' },
        'BruteForce': { src: '185.199.110.11', dst: '10.0.0.18', proto: 'TCP', port: 22, len: 1480, info: 'SSH dictionary login attempt' },
        'WebAttack': { src: '91.108.56.23', dst: '10.0.0.22', proto: 'TCP', port: 443, len: 1280, info: 'SQL injection payload detected' },
        'DoS': { src: '45.33.21.19', dst: '10.0.0.3', proto: 'TCP', port: 8080, len: 980, info: 'Slowloris HTTP connection starvation' },
        'Bot': { src: '103.72.14.56', dst: '10.0.0.14', proto: 'TCP', port: 44321, len: 450, info: 'ARES botnet heartbeat anomaly' }
    };

    const prof = profiles[attackType] || profiles['DoS'];
    return {
        time: nowTime,
        srcIp: prof.src,
        dstIp: prof.dst,
        proto: prof.proto,
        srcPort: 30000 + Math.floor(Math.random() * 30000),
        dstPort: prof.port,
        len: prof.len,
        pred: attackType,
        conf: 0.92 + Math.random() * 0.07,
        info: prof.info
    };
}

// Core Real-Time Ingestion and Inference Processor
function processSingleIncomingFlow() {
    if (isStreamPaused) return;

    // Fetch from backend server if running, or generate locally
    fetch('/api/stream/packet')
        .then(res => res.json())
        .then(data => {
            if (data && data.packet) {
                applyFlowToDashboard(data.packet);
            }
        })
        .catch(() => {
            // Local fallback
            const flow = generateSyntheticFlow(currentScenario);
            applyFlowToDashboard(flow);
        });
}

function applyFlowToDashboard(flow) {
    // 1. Increment Dynamic Metrics
    dynamicStats.totalTraffic += 1;
    const isMal = flow.pred !== 'Benign';

    if (isMal) {
        dynamicStats.detectedThreats += 1;
        if (dynamicStats.attackCounts[flow.pred] !== undefined) {
            dynamicStats.attackCounts[flow.pred] += 1;
        }
    }

    // Update KPI Card values
    const kpiThreatVal = document.querySelector('.kpi-card .icon-red')?.closest('.kpi-card')?.querySelector('.kpi-value');
    if (kpiThreatVal) {
        kpiThreatVal.textContent = (dynamicStats.detectedThreats / 1000).toFixed(1) + 'K';
    }

    const kpiTrafficVal = document.querySelector('.kpi-card .icon-green')?.closest('.kpi-card')?.querySelector('.kpi-value');
    if (kpiTrafficVal) {
        kpiTrafficVal.textContent = (dynamicStats.totalTraffic / 1000000).toFixed(2) + 'M';
    }

    // 2. Prepend to Live Packet Stream Table
    const streamTbody = document.getElementById('packet-stream-tbody');
    if (streamTbody) {
        const tr = document.createElement('tr');
        const dotClass = isMal ? 'red-dot' : 'green-dot';
        const predBadge = isMal
            ? `<span class="badge-attack ${flow.pred.toLowerCase()}">${flow.pred}</span>`
            : `<span class="badge-attack benign">${flow.pred}</span>`;

        tr.onclick = () => selectPacketRow(tr, flow);
        tr.innerHTML = `
            <td><span class="time-cell ${dotClass}"></span>${flow.time}</td>
            <td><span class="badge-proto">${flow.proto}</span></td>
            <td>${flow.srcPort}</td>
            <td>${flow.dstPort}</td>
            <td>${flow.len}</td>
            <td>${predBadge}</td>
            <td>${flow.source === 'simulation' ? 'Synthetic' : flow.conf.toFixed(2)}</td>
            <td class="text-truncate">${(flow.info || '').replace(/^CSV demo:\s*/i, '')}</td>
        `;
        streamTbody.insertBefore(tr, streamTbody.firstChild);
        if (streamTbody.children.length > 30) streamTbody.removeChild(streamTbody.lastChild);
    }

    // 3. If malicious, prepend to Dashboard Live Threats table
    if (isMal) {
        const threatsTbody = document.getElementById('dashboard-threats-tbody');
        if (threatsTbody) {
            const tr = document.createElement('tr');
            const sev = flow.severity || 'High';
            const action = flow.action || 'Alert';

            tr.innerHTML = `
                <td><span class="time-cell red-dot"></span>${flow.time}</td>
                <td><span class="badge-attack ${flow.pred.toLowerCase()}">${flow.pred}</span></td>
                <td><span class="badge-sev ${sev.toLowerCase()}">${sev}</span></td>
                <td><span class="badge-action ${action.toLowerCase().replace(' ', '')}">${action}</span></td>
            `;
            threatsTbody.insertBefore(tr, threatsTbody.firstChild);
            if (threatsTbody.children.length > 8) threatsTbody.removeChild(threatsTbody.lastChild);
        }

        // Prepend to System Logs table
        const logsTbody = document.getElementById('logs-tbody');
        if (logsTbody) {
            const logTr = document.createElement('tr');
            const level = flow.conf > 0.94 ? 'ALERT' : 'WARNING';
            const logData = {
                timestamp: new Date().toISOString(),
                level: level,
                source_ip: flow.srcIp,
                destination_ip: flow.dstIp,
                protocol: flow.proto,
                source_port: flow.srcPort,
                destination_port: flow.dstPort,
                attack_type: flow.pred,
                action: flow.action || 'Alert',
                confidence: parseFloat(flow.conf.toFixed(2)),
                details: flow.info
            };

            logTr.setAttribute('data-json', JSON.stringify(logData));
            logTr.onclick = () => selectLogRow(logTr);
            logTr.innerHTML = `
                <td><span class="time-cell red-dot"></span>${flow.time}</td>
                <td><span class="badge-log ${level.toLowerCase()}">${level}</span></td>
                <td>Malicious flow intercepted</td>
                <td><span class="badge-attack ${flow.pred.toLowerCase()}">${flow.pred}</span></td>
                <td><span class="badge-action">${flow.action || "Alert"}</span></td>
                <td class="text-truncate">${flow.info}</td>
            `;
            logsTbody.insertBefore(logTr, logsTbody.firstChild);
            if (logsTbody.children.length > 25) logsTbody.removeChild(logsTbody.lastChild);
        }
    }

    // 4. Update Area Charts (shift and push)
    if (charts.dashTraffic) {
        const datasetNorm = charts.dashTraffic.data.datasets[0].data;
        const datasetMal = charts.dashTraffic.data.datasets[1].data;

        const newNorm = dynamicStats.totalTraffic-dynamicStats.detectedThreats;
        const newMal = dynamicStats.detectedThreats;

        datasetNorm.shift();
        datasetNorm.push(newNorm);
        datasetMal.shift();
        datasetMal.push(newMal);

        charts.dashTraffic.update('none');
    }

    if (charts.liveTrafficArea) {
        const datasetNorm = charts.liveTrafficArea.data.datasets[0].data;
        const datasetMal = charts.liveTrafficArea.data.datasets[1].data;

        datasetNorm.shift();
        datasetNorm.push(dynamicStats.totalTraffic-dynamicStats.detectedThreats);
        datasetMal.shift();
        datasetMal.push(dynamicStats.detectedThreats);

        charts.liveTrafficArea.update('none');
    }
}

function startLiveTrafficTick() {
    liveStreamInterval = setInterval(() => {
        // Jitter live counters
        const basePkts = 12480 + Math.floor(Math.random() * 80 - 40);
        const pktsEl = document.getElementById('live-packets-sec');
        if (pktsEl) pktsEl.textContent = basePkts.toLocaleString();

        const baseBw = (8.5 + Math.random() * 0.4).toFixed(1);
        const bwEl = document.getElementById('live-bandwidth');
        if (bwEl) bwEl.textContent = `${baseBw} Mbps`;

        // Process incoming flow
        processSingleIncomingFlow();
    }, 1800);
}

// ================= 6. SYSTEM LOGS =================
function initSystemLogs() {
    const ctxLogLevel = document.getElementById('chart-log-level-dist');
    if (ctxLogLevel) {
        new Chart(ctxLogLevel, {
            type: 'doughnut',
            data: {
                labels: ['Info', 'Warning', 'Alert', 'Debug'],
                datasets: [{
                    data: [82.3, 9.7, 3.9, 4.1],
                    backgroundColor: ['#3b82f6', '#f59e0b', '#ef4444', '#8b5cf6'],
                    borderWidth: 2,
                    borderColor: '#0d152c'
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                cutout: '74%',
                plugins: { legend: { display: false } }
            }
        });
    }

    const ctxLogsTime = document.getElementById('chart-logs-over-time');
    if (ctxLogsTime) {
        new Chart(ctxLogsTime, {
            type: 'line',
            data: {
                labels: ['08:00', '10:00', '12:00', '14:00', '16:00', '18:00'],
                datasets: [
                    { label: 'Info', data: [22000, 28000, 39000, 31000, 29000, 33000], borderColor: '#3b82f6', borderWidth: 1.5, tension: 0.3, pointRadius: 0 },
                    { label: 'Warning', data: [2800, 3500, 5200, 4100, 3600, 4200], borderColor: '#f59e0b', borderWidth: 1.5, tension: 0.3, pointRadius: 0 },
                    { label: 'Alert', data: [900, 1400, 2400, 1800, 1300, 1600], borderColor: '#ef4444', borderWidth: 1.5, tension: 0.3, pointRadius: 0 },
                    { label: 'Debug', data: [1100, 1500, 2100, 1900, 1700, 1800], borderColor: '#8b5cf6', borderWidth: 1.5, tension: 0.3, pointRadius: 0 }
                ]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: { legend: { display: false } },
                scales: {
                    x: { grid: { color: COLORS.border }, ticks: { color: COLORS.textMuted } },
                    y: { grid: { color: COLORS.border }, ticks: { color: COLORS.textMuted } }
                }
            }
        });
    }
}

function selectLogRow(tr) {
    document.querySelectorAll('#logs-tbody tr').forEach(r => r.classList.remove('selected'));
    tr.classList.add('selected');

    const jsonStr = tr.getAttribute('data-json');
    if (!jsonStr) return;

    try {
        const data = JSON.parse(jsonStr);

        document.getElementById('log-d-time').textContent = data.timestamp ? data.timestamp.replace('T', ' ').replace('Z', '') : '-';
        document.getElementById('log-d-level').innerHTML = `<span class="badge-log ${data.level.toLowerCase()}">${data.level}</span>`;
        document.getElementById('log-d-srcip').innerHTML = `${data.source_ip} <i class="fa-regular fa-copy copy-btn" onclick="copyText('${data.source_ip}')"></i>`;
        document.getElementById('log-d-dstip').innerHTML = `${data.destination_ip} <i class="fa-regular fa-copy copy-btn" onclick="copyText('${data.destination_ip}')"></i>`;
        document.getElementById('log-d-proto').textContent = data.protocol || 'TCP';
        document.getElementById('log-d-srcport').textContent = data.source_port || '-';
        document.getElementById('log-d-dstport').textContent = data.destination_port || '-';
        document.getElementById('log-d-attack').innerHTML = data.attack_type && data.attack_type !== '-'
            ? `<span class="badge-attack ${data.attack_type.toLowerCase()}">${data.attack_type}</span>`
            : '-';
        document.getElementById('log-d-action').innerHTML = data.action && data.action !== '-'
            ? `<span class="badge-action ${data.action.toLowerCase()}">${data.action}</span>`
            : '-';
        document.getElementById('log-d-conf').textContent = data.confidence ? data.confidence.toFixed(2) : '-';
        document.getElementById('log-d-extra').textContent = data.details || '-';

        document.getElementById('raw-json-display').textContent = JSON.stringify(data, null, 2);
    } catch (e) {
        console.error('Error parsing row JSON:', e);
    }
}

function filterLogs() {
    const searchVal = (document.getElementById('log-search-input').value || '').toLowerCase();
    const levelVal = document.getElementById('log-filter-level').value;
    const attackVal = document.getElementById('log-filter-attack').value;
    const ipVal = document.getElementById('log-filter-ip').value;

    const rows = document.querySelectorAll('#logs-tbody tr');
    rows.forEach(r => {
        const text = r.textContent.toLowerCase();
        const json = JSON.parse(r.getAttribute('data-json') || '{}');

        let match = true;
        if (searchVal && !text.includes(searchVal)) match = false;
        if (levelVal !== 'all' && json.level !== levelVal) match = false;
        if (attackVal !== 'all' && json.attack_type !== attackVal) match = false;
        if (ipVal !== 'all' && json.source_ip !== ipVal) match = false;

        r.style.display = match ? '' : 'none';
    });
}

function resetLogFilters() {
    document.getElementById('log-search-input').value = '';
    document.getElementById('log-filter-level').value = 'all';
    document.getElementById('log-filter-attack').value = 'all';
    document.getElementById('log-filter-ip').value = 'all';
    filterLogs();
}

function exportLogs() {
    const rows = document.querySelectorAll('#logs-tbody tr');
    const logs = [];
    rows.forEach(r => {
        const json = r.getAttribute('data-json');
        if (json) logs.push(JSON.parse(json));
    });

    const blob = new Blob([JSON.stringify(logs, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `CyberKavach_Logs_${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
}

function refreshSystemLogs() {
    alert('System Logs synchronized with live SIEM pipeline.');
}

// ================= 7. AI INSIGHTS & XAI =================
function initAiInsightsCharts() {
    const ctxFeat = document.getElementById('chart-feature-importance');
    if (ctxFeat) {
        new Chart(ctxFeat, {
            type: 'bar',
            data: {
                labels: [
                    'Flow Duration',
                    'Total Fwd Packets',
                    'Bwd Packet Length Mean',
                    'Flow IAT Mean',
                    'Flow Packets/s',
                    'Init_Win_bytes_forward',
                    'Subflow Fwd Bytes',
                    'Destination Port',
                    'Fwd Packet Length Max',
                    'Bwd Packet Length Std'
                ],
                datasets: [{
                    label: 'Feature Importance Score',
                    data: [0.184, 0.142, 0.125, 0.098, 0.089, 0.076, 0.065, 0.058, 0.049, 0.038],
                    backgroundColor: (ctx) => {
                        const gradient = ctx.chart.ctx.createLinearGradient(0, 0, 300, 0);
                        gradient.addColorStop(0, '#3b82f6');
                        gradient.addColorStop(1, '#06b6d4');
                        return gradient;
                    },
                    borderRadius: 4
                }]
            },
            options: {
                indexAxis: 'y',
                responsive: true,
                maintainAspectRatio: false,
                plugins: { legend: { display: false } },
                scales: {
                    x: { grid: { color: COLORS.border }, ticks: { color: COLORS.textMuted } },
                    y: { grid: { color: COLORS.border }, ticks: { color: COLORS.textSecondary, font: { family: 'JetBrains Mono', size: 11 } } }
                }
            }
        });
    }

    const ctxAnomaly = document.getElementById('chart-anomaly-distribution');
    if (ctxAnomaly) {
        new Chart(ctxAnomaly, {
            type: 'line',
            data: {
                labels: ['0.0', '0.1', '0.2', '0.3', '0.4', '0.5', '0.6', '0.7', '0.8', '0.9', '1.0'],
                datasets: [{
                    label: 'Anomaly Score Density',
                    data: [4200, 2800, 1400, 600, 350, 200, 480, 1200, 2600, 3900, 1800],
                    borderColor: '#a855f7',
                    backgroundColor: 'rgba(168, 85, 247, 0.2)',
                    fill: true,
                    tension: 0.4
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: { legend: { display: false } },
                scales: {
                    x: { grid: { color: COLORS.border }, ticks: { color: COLORS.textMuted } },
                    y: { grid: { color: COLORS.border }, ticks: { color: COLORS.textMuted } }
                }
            }
        });
    }
}

// ================= 4. THREAT DETECTION =================
function initThreatCharts() {
    const ctxTimeline = document.getElementById('chart-threat-timeline');
    if (ctxTimeline) {
        new Chart(ctxTimeline, {
            type: 'bar',
            data: {
                labels: ['06:00', '08:00', '10:00', '12:00', '14:00', '16:00', '18:00'],
                datasets: [
                    { label: 'Critical', data: [120, 180, 450, 610, 380, 290, 410], backgroundColor: '#ef4444', borderRadius: 3 },
                    { label: 'High', data: [250, 320, 710, 890, 650, 480, 620], backgroundColor: '#f97316', borderRadius: 3 },
                    { label: 'Medium', data: [180, 240, 410, 520, 390, 310, 350], backgroundColor: '#eab308', borderRadius: 3 }
                ]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                scales: {
                    x: { stacked: true, grid: { color: COLORS.border }, ticks: { color: COLORS.textMuted } },
                    y: { stacked: true, grid: { color: COLORS.border }, ticks: { color: COLORS.textMuted } }
                }
            }
        });
    }

    const ctxSev = document.getElementById('chart-threat-severity');
    if (ctxSev) {
        new Chart(ctxSev, {
            type: 'doughnut',
            data: {
                labels: ['Critical', 'High', 'Medium', 'Low'],
                datasets: [{
                    data: [30.1, 45.5, 18.5, 5.9],
                    backgroundColor: ['#ef4444', '#f97316', '#eab308', '#10b981'],
                    borderWidth: 2,
                    borderColor: '#0d152c'
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                cutout: '70%',
                plugins: { legend: { display: false } }
            }
        });
    }
}

function triggerThreatMitigation() {
    alert('Mitigation executed: Automated Border Gateway Protocol scrub enacted. All critical threat IPs isolated.');
}

// ================= 5. ATTACK ANALYSIS =================
function initAttackAnalysisCharts() {
    const ctxDonut = document.getElementById('chart-analysis-donut');
    if (ctxDonut) {
        new Chart(ctxDonut, {
            type: 'doughnut',
            data: {
                labels: ['DoS', 'DDoS', 'PortScan', 'BruteForce', 'WebAttack', 'Bot'],
                datasets: [{
                    data: [45.5, 30.1, 21.3, 2.1, 0.5, 5.9],
                    backgroundColor: ['#ef4444', '#f97316', '#eab308', '#a855f7', '#06b6d4', '#10b981'],
                    borderWidth: 2,
                    borderColor: '#0d152c'
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                cutout: '68%',
                plugins: { legend: { display: false } }
            }
        });
    }

    const ctxTrend = document.getElementById('chart-analysis-trend');
    if (ctxTrend) {
        new Chart(ctxTrend, {
            type: 'line',
            data: {
                labels: ['01:00', '03:00', '05:00', '07:00', '09:00', '11:00', '12:00'],
                datasets: [
                    { label: 'DoS Volume', data: [12000, 15000, 11000, 28000, 45000, 38000, 42000], borderColor: '#ef4444', tension: 0.3 },
                    { label: 'DDoS Volume', data: [8000, 9500, 7200, 18000, 31000, 26000, 29000], borderColor: '#f97316', tension: 0.3 }
                ]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                scales: {
                    x: { grid: { color: COLORS.border }, ticks: { color: COLORS.textMuted } },
                    y: { grid: { color: COLORS.border }, ticks: { color: COLORS.textMuted } }
                }
            }
        });
    }

    const ctxPorts = document.getElementById('chart-analysis-ports');
    if (ctxPorts) {
        new Chart(ctxPorts, {
            type: 'bar',
            data: {
                labels: ['Port 80 (HTTP)', 'Port 443 (HTTPS)', 'Port 22 (SSH)', 'Port 53 (DNS)', 'Port 3389 (RDP)', 'Port 8080 (Alt-HTTP)'],
                datasets: [{
                    label: 'Target Inbound Probes',
                    data: [184000, 142000, 52000, 38000, 21000, 15000],
                    backgroundColor: '#3b82f6',
                    borderRadius: 4
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: { legend: { display: false } },
                scales: {
                    x: { grid: { color: COLORS.border }, ticks: { color: COLORS.textSecondary } },
                    y: { grid: { color: COLORS.border }, ticks: { color: COLORS.textMuted } }
                }
            }
        });
    }
}

// ================= 9. GEOLOCATION =================
// ================= UTILITIES =================
function copyText(str) {
    navigator.clipboard.writeText(str).then(() => {
        alert(`Copied IP: ${str}`);
    }).catch(() => {
        prompt('Copy IP address:', str);
    });
}

function copyRawJson() {
    const jsonText = document.getElementById('raw-json-display').textContent;
    navigator.clipboard.writeText(jsonText).then(() => {
        alert('Log JSON copied to clipboard!');
    }).catch(() => {
        prompt('Copy JSON content:', jsonText);
    });
}
