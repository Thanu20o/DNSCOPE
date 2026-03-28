const API_URL = 'http://localhost:5000/api';

// State
let isRunning = false;
let updateInterval = null;
let startTime = null;

// DOM Elements
const startBtn = document.getElementById('start-btn');
const stopBtn = document.getElementById('stop-btn');
const resetBtn = document.getElementById('reset-btn');
const simulateBtn = document.getElementById('simulate-btn');
const statusDot = document.getElementById('system-status-dot');
const statusText = document.getElementById('system-status-text');

// Charts
let trafficChart, threatChart;

function initCharts() {
    const ctx1 = document.getElementById('trafficChart').getContext('2d');
    trafficChart = new Chart(ctx1, {
        type: 'line',
        data: {
            labels: [],
            datasets: [{
                label: 'Queries per Minute',
                data: [],
                borderColor: '#3b82f6',
                backgroundColor: 'rgba(59, 130, 246, 0.1)',
                tension: 0.4,
                fill: true
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: { legend: { display: false } },
            scales: {
                y: { grid: { color: '#334155' }, ticks: { color: '#94a3b8' } },
                x: { grid: { display: false }, ticks: { color: '#94a3b8' } }
            }
        }
    });

    const ctx2 = document.getElementById('threatChart').getContext('2d');
    threatChart = new Chart(ctx2, {
        type: 'doughnut',
        data: {
            labels: ['Safe', 'Suspicious'],
            datasets: [{
                data: [100, 0],
                backgroundColor: ['#22c55e', '#ef4444'],
                borderWidth: 0
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: { legend: { position: 'bottom', labels: { color: '#94a3b8' } } }
        }
    });
}

// API Calls
async function startMonitoring() {
    try {
        await fetch(`${API_URL}/start`, { method: 'POST' });
        isRunning = true;
        updateUIState();
        startDataFetch();
    } catch (e) { console.error(e); }
}

async function stopMonitoring() {
    try {
        await fetch(`${API_URL}/stop`, { method: 'POST' });
        isRunning = false;
        updateUIState();
        stopDataFetch();
    } catch (e) { console.error(e); }
}

async function resetData() {
    try {
        await fetch(`${API_URL}/reset`, { method: 'POST' });
        // Clear UI
        document.getElementById('total-queries').innerText = '0';
        document.getElementById('suspicious-queries').innerText = '0';
        document.getElementById('qpm-value').innerText = '0';
        document.getElementById('logs-body').innerHTML = '';
        trafficChart.data.labels = [];
        trafficChart.data.datasets[0].data = [];
        trafficChart.update();
    } catch (e) { console.error(e); }
}

async function simulateAttack() {
    try {
        await fetch(`${API_URL}/simulate`, { method: 'POST' });
        fetchData(); // Immediate update
    } catch (e) { console.error(e); }
}

// Global Logs Storage
let currentLogs = [];

async function fetchData() {
    try {
        const statsRes = await fetch(`${API_URL}/stats`);
        const stats = await statsRes.json();

        const logsRes = await fetch(`${API_URL}/logs`);
        currentLogs = await logsRes.json();

        updateDashboard(stats, currentLogs);
    } catch (e) { console.error(e); }
}

function updateDashboard(stats, logs) {
    // Update Stats
    document.getElementById('total-queries').innerText = stats.total_queries;
    document.getElementById('suspicious-queries').innerText = stats.suspicious_queries;
    document.getElementById('qpm-value').innerText = stats.qpm;

    if (stats.start_time) {
        const diff = Math.floor(Date.now() / 1000) - Math.floor(stats.start_time);
        const h = Math.floor(diff / 3600).toString().padStart(2, '0');
        const m = Math.floor((diff % 3600) / 60).toString().padStart(2, '0');
        const s = (diff % 60).toString().padStart(2, '0');
        document.getElementById('uptime').innerText = `${h}:${m}:${s}`;
    }

    // Update Charts
    const now = new Date().toLocaleTimeString();
    if (trafficChart.data.labels.length > 20) {
        trafficChart.data.labels.shift();
        trafficChart.data.datasets[0].data.shift();
    }
    trafficChart.data.labels.push(now);
    trafficChart.data.datasets[0].data.push(stats.qpm);
    trafficChart.update();

    const safe = stats.total_queries - stats.suspicious_queries;
    threatChart.data.datasets[0].data = [safe, stats.suspicious_queries];
    threatChart.update();

    // Update Logs
    const tbody = document.getElementById('logs-body');
    tbody.innerHTML = logs.slice().reverse().map(log => `
        <tr>
            <td>${log.timestamp}</td>
            <td style="font-family: monospace; color: #e2e8f0;">
                <div style="width: 200px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis;" title="${log.domain}">
                    ${log.domain}
                </div>
            </td>
            <td><span class="status-badge ${log.status === 'Suspicious' ? 'suspicious' : ''}" 
                      style="${log.status === 'Safe' ? 'background-color: rgba(34, 197, 94, 0.1); color: var(--accent-green);' : ''}">
                ${log.status}
            </span></td>
            <td>${log.reason}</td>
            <td>${log.entropy}</td>
            <td style="font-weight: bold; color: ${log.score > 50 ? 'var(--accent-red)' : 'var(--accent-green)'};">${log.score}</td>
            <td><button class="view-btn" onclick="viewDetails(${log.id})">View</button></td>
        </tr>
    `).join('');
}

// Modal Logic
const modal = document.getElementById("details-modal");
const span = document.getElementsByClassName("close-modal")[0];

window.viewDetails = function (id) {
    const log = currentLogs.find(l => l.id === id);
    if (log) {
        document.getElementById('modal-time').innerText = log.timestamp;
        document.getElementById('modal-domain').innerText = log.domain;
        document.getElementById('modal-src').innerText = log.source || 'N/A';
        document.getElementById('modal-dst').innerText = log.destination || 'N/A';
        document.getElementById('modal-type').innerText = log.type || 'A';
        document.getElementById('modal-status').innerText = log.status;
        document.getElementById('modal-score').innerText = log.score;
        document.getElementById('modal-entropy').innerText = log.entropy;
        document.getElementById('modal-reason').innerText = log.reason;

        modal.style.display = "block";
    }
}

span.onclick = function () {
    modal.style.display = "none";
}

window.onclick = function (event) {
    if (event.target == modal) {
        modal.style.display = "none";
    }
}

function updateUIState() {
    startBtn.disabled = isRunning;
    stopBtn.disabled = !isRunning;
    if (isRunning) {
        statusDot.classList.remove('inactive');
        statusDot.classList.add('active');
        statusText.innerText = "Monitoring Active";
        statusText.style.color = "#22c55e";
    } else {
        statusDot.classList.remove('active');
        statusDot.classList.add('inactive');
        statusText.innerText = "System Idle";
        statusText.style.color = "#94a3b8";
    }
}

function startDataFetch() {
    if (updateInterval) clearInterval(updateInterval);
    updateInterval = setInterval(fetchData, 2000);
}

function stopDataFetch() {
    if (updateInterval) clearInterval(updateInterval);
}

// Event Listeners
startBtn.addEventListener('click', startMonitoring);
stopBtn.addEventListener('click', stopMonitoring);
resetBtn.addEventListener('click', resetData);
simulateBtn.addEventListener('click', simulateAttack);

// Init
initCharts();
updateUIState();
