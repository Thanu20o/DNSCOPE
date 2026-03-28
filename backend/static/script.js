const API_URL = '/api';

// State
let isRunning = false;
let updateInterval = null;
let trafficChart, riskChart, queryTypesChart;
let currentLogs = [];
let currentFilter = 'all';
let currentListType = 'whitelist'; // For settings tab
let whitelist = [];
let blacklist = [];

// DOM Elements
const startBtn = document.getElementById('start-btn');
const stopBtn = document.getElementById('stop-btn');
const popupContainer = document.getElementById('popup-container');

// View Switching
function switchView(viewName) {
    document.querySelectorAll('.view-section').forEach(el => el.style.display = 'none');
    document.getElementById(`${viewName}-view`).style.display = 'block';

    document.querySelectorAll('.sidebar nav a').forEach(el => el.classList.remove('active'));
    document.getElementById(`nav-${viewName}`).classList.add('active');

    const titles = { 'dashboard': 'Dashboard', 'logs': 'Logs', 'settings': 'Settings' };
    document.getElementById('page-title').innerText = titles[viewName];

    // Load domain lists when switching to settings
    if (viewName === 'settings') {
        loadDomainLists();
    }
}

// Charts Initialization
function initCharts() {
    const ctx1 = document.getElementById('trafficChart').getContext('2d');
    trafficChart = new Chart(ctx1, {
        type: 'line',
        data: {
            labels: [],
            datasets: [{
                label: 'Queries per Minute',
                data: [],
                borderColor: '#2dd4bf',
                backgroundColor: 'rgba(45, 212, 191, 0.1)',
                tension: 0.4,
                fill: true,
                pointRadius: 0
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: { legend: { display: false } },
            scales: {
                y: { grid: { color: '#1e293b' }, ticks: { color: '#94a3b8' } },
                x: { grid: { display: false }, ticks: { color: '#94a3b8' } }
            }
        }
    });

    const ctx2 = document.getElementById('riskChart').getContext('2d');
    riskChart = new Chart(ctx2, {
        type: 'doughnut',
        data: {
            labels: ['Low', 'Medium', 'High'],
            datasets: [{
                data: [100, 0, 0],
                backgroundColor: ['#2dd4bf', '#f97316', '#ef4444'],
                borderWidth: 0,
                cutout: '70%'
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: { legend: { display: false } }
        }
    });

    const ctx3 = document.getElementById('queryTypesChart').getContext('2d');
    queryTypesChart = new Chart(ctx3, {
        type: 'bar',
        data: {
            labels: ['A', 'AAAA', 'CNAME', 'TXT', 'MX'],
            datasets: [{
                label: 'Count',
                data: [0, 0, 0, 0, 0],
                backgroundColor: '#3b82f6',
                borderRadius: 4,
                barThickness: 20
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: { legend: { display: false } },
            scales: {
                y: { grid: { color: '#1e293b' }, ticks: { color: '#94a3b8' } },
                x: { grid: { display: false }, ticks: { color: '#94a3b8' } }
            }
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

async function fetchData() {
    try {
        const statsRes = await fetch(`${API_URL}/stats`);
        const stats = await statsRes.json();

        const logsRes = await fetch(`${API_URL}/logs`);
        const logs = await logsRes.json();

        const newSuspicious = logs.filter(l => l.status === 'Suspicious' && !currentLogs.find(cl => cl.id === l.id));
        newSuspicious.forEach(log => showPopup(log));

        currentLogs = logs;
        updateDashboard(stats, logs);
    } catch (e) { console.error(e); }
}

function updateDashboard(stats, logs) {
    document.getElementById('total-queries').innerText = stats.total_queries;
    document.getElementById('suspicious-queries').innerText = stats.suspicious_queries;
    document.getElementById('qpm-value').innerText = stats.qpm;
    document.getElementById('nxdomain-count').innerText = stats.nxdomain_count || 0;

    const now = new Date().toLocaleTimeString();
    if (trafficChart.data.labels.length > 20) {
        trafficChart.data.labels.shift();
        trafficChart.data.datasets[0].data.shift();
    }
    trafficChart.data.labels.push(now);
    trafficChart.data.datasets[0].data.push(stats.qpm);
    trafficChart.update();

    const total = stats.total_queries || 1;
    const high = stats.suspicious_queries;
    const low = total - high;
    riskChart.data.datasets[0].data = [low, 0, high];
    riskChart.update();

    if (stats.query_types) {
        const types = ['A', 'AAAA', 'CNAME', 'TXT', 'MX'];
        const data = types.map(t => stats.query_types[t] || 0);
        queryTypesChart.data.datasets[0].data = data;
        queryTypesChart.update();
    }

    renderLogs();
    renderRecentAlerts(logs);
}

function renderLogs() {
    const tbody = document.getElementById('logs-body');
    let filteredLogs = currentLogs.slice().reverse();

    if (currentFilter === 'suspicious') {
        filteredLogs = filteredLogs.filter(l => l.status === 'Suspicious');
    } else if (currentFilter === 'high_entropy') {
        filteredLogs = filteredLogs.filter(l => l.entropy > 4.1);
    }

    // Apply Filter Bar
    const searchVal = document.getElementById('search-filter') ? document.getElementById('search-filter').value.toLowerCase() : '';
    const directionVal = document.getElementById('direction-filter') ? document.getElementById('direction-filter').value : 'all';
    const behaviorVal = document.getElementById('behavior-filter') ? document.getElementById('behavior-filter').value : 'all';
    const protocolVal = document.getElementById('protocol-filter') ? document.getElementById('protocol-filter').value : 'all';

    if (searchVal) {
        filteredLogs = filteredLogs.filter(l =>
            (l.domain && l.domain.toLowerCase().includes(searchVal)) ||
            (l.source && l.source.toLowerCase().includes(searchVal)) ||
            (l.destination && l.destination.toLowerCase().includes(searchVal))
        );
    }

    if (directionVal === 'outbound') {
        filteredLogs = filteredLogs.filter(l => l.source && l.source.startsWith('10.')); // Assuming 10.x.x.x is local
    } else if (directionVal === 'inbound') {
        filteredLogs = filteredLogs.filter(l => l.destination && l.destination.startsWith('10.'));
    }

    if (behaviorVal === 'suspicious') {
        filteredLogs = filteredLogs.filter(l => l.status === 'Suspicious');
    } else if (behaviorVal === 'high_entropy') {
        filteredLogs = filteredLogs.filter(l => l.entropy > 4.1);
    }

    // Note: Protocol filtering simulated if not explicitly in logs

    tbody.innerHTML = filteredLogs.map(log => `
        <tr>
            <td>${log.timestamp}</td>
            <td>${log.source || 'Unknown'}</td>
            <td>${log.destination || 'Unknown'}</td>
            <td><span style="color: #3b82f6; font-weight: 600;">${log.type || 'A'}</span></td>
            <td>${log.domain.substring(0, 30)}${log.domain.length > 30 ? '...' : ''}</td>
            <td>${log.entropy}</td>
            <td><span class="badge ${log.score > 50 ? 'red' : 'green'}">${log.score || 0}</span></td>
            <td><button class="btn-sm btn-primary-outline" onclick="viewLogDetails('${log.id}')">View</button></td>
        </tr>
    `).join('');
}

function renderRecentAlerts(logs) {
    const container = document.getElementById('recent-alerts-list');
    const alerts = logs.filter(l => l.status === 'Suspicious').slice(-3).reverse();

    if (alerts.length === 0) {
        container.innerHTML = '<p style="color: var(--text-secondary); padding: 1rem;">No recent alerts detected.</p>';
        return;
    }

    container.innerHTML = alerts.map(alert => `
        <div class="alert-item" style="background: var(--bg-card); padding: 1rem; margin-bottom: 0.5rem; border-left: 4px solid var(--accent-red); border-radius: 4px;">
            <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 0.5rem;">
                <span style="color: var(--accent-red); font-weight: 600; font-size: 0.9rem;">
                    <i class="fa-solid fa-triangle-exclamation"></i> ${alert.reason}
                </span>
                <span style="color: var(--text-secondary); font-size: 0.8rem;">${alert.timestamp}</span>
            </div>
            <div style="color: var(--text-primary); font-family: monospace; margin-top: 0.5rem; font-size: 0.85rem;">${alert.domain}</div>
            <div style="display: flex; gap: 1rem; margin-top: 0.5rem; font-size: 0.8rem;">
                <span style="color: var(--text-secondary);">Source: <span style="color: var(--accent-teal);">${alert.source || 'Unknown'}</span></span>
                <span style="color: var(--text-secondary);">Entropy: <span style="color: var(--accent-orange);">${alert.entropy}</span></span>
                <span style="color: var(--text-secondary);">Risk: <span style="color: var(--accent-red);">${alert.score || 0}</span></span>
            </div>
        </div>
    `).join('');
}

function setLogFilter(filter) {
    currentFilter = filter;
    document.querySelectorAll('.pill').forEach(p => p.classList.remove('active'));
    if (window.event && window.event.target) {
        window.event.target.classList.add('active');
    }
    renderLogs();
}

function applyFilters() {
    renderLogs();
}

function resetFilters() {
    if (document.getElementById('direction-filter')) document.getElementById('direction-filter').value = 'all';
    if (document.getElementById('behavior-filter')) document.getElementById('behavior-filter').value = 'all';
    if (document.getElementById('protocol-filter')) document.getElementById('protocol-filter').value = 'all';
    if (document.getElementById('search-filter')) document.getElementById('search-filter').value = '';

    currentFilter = 'all';
    document.querySelectorAll('.pill').forEach(p => p.classList.remove('active'));
    const pills = document.querySelectorAll('.pill');
    if (pills.length > 0) {
        pills[0].classList.add('active');
    }

    renderLogs();
}

function viewLogDetails(id) {
    const log = currentLogs.find(l => String(l.id) === String(id));
    if (!log) return;

    const modal = document.getElementById('log-modal');
    const body = document.getElementById('log-modal-body');

    if (modal && body) {
        body.innerHTML = `
            <p><strong>Timestamp:</strong> ${log.timestamp}</p>
            <p><strong>Domain:</strong> ${log.domain}</p>
            <p><strong>Source IP:</strong> ${log.source || 'Unknown'}</p>
            <p><strong>Destination IP:</strong> ${log.destination || 'Unknown'}</p>
            <p><strong>Query Type:</strong> ${log.type || 'A'}</p>
            <p><strong>Detection Status:</strong> ${log.status || 'Normal'}</p>
            <p><strong>Risk Score:</strong> ${log.score || 0}</p>
            <p><strong>Entropy:</strong> ${log.entropy || 0}</p>
            ${log.reason ? '<p><strong>Reason:</strong> ' + log.reason + '</p>' : ''}
        `;
        modal.style.display = 'flex';
    }
}

function closeModal() {
    const modal = document.getElementById('log-modal');
    if (modal) modal.style.display = 'none';
}

// Close modal when clicking outside
window.addEventListener('click', function (event) {
    const modal = document.getElementById('log-modal');
    if (event.target == modal) {
        modal.style.display = 'none';
    }
});

function showPopup(log) {
    const popup = document.createElement('div');
    popup.className = 'alert-popup';
    popup.innerHTML = `
        <div class="icon"><i class="fa-solid fa-triangle-exclamation"></i></div>
        <div class="content">
            <h4>Suspicious Activity Detected</h4>
            <p>${log.domain.substring(0, 30)}...</p>
        </div>
    `;
    popupContainer.appendChild(popup);
    setTimeout(() => {
        popup.style.opacity = '0';
        setTimeout(() => popup.remove(), 300);
    }, 5000);
}

function updateSlider(id, value) {
    document.getElementById(id).innerText = value;
}

function updateUIState() {
    startBtn.disabled = isRunning;
    stopBtn.disabled = !isRunning;
    const dot = document.getElementById('system-status-dot');
    const text = document.getElementById('system-status-text');

    if (isRunning) {
        dot.style.backgroundColor = '#2dd4bf';
        dot.style.boxShadow = '0 0 8px #2dd4bf';
        text.innerText = "System Active";
        text.style.color = "#2dd4bf";
    } else {
        dot.style.backgroundColor = '#94a3b8';
        dot.style.boxShadow = 'none';
        text.innerText = "System Idle";
        text.style.color = "#94a3b8";
    }
}

function startDataFetch() {
    if (updateInterval) clearInterval(updateInterval);
    updateInterval = setInterval(fetchData, 2000);
}

function stopDataFetch() {
    if (updateInterval) clearInterval(updateInterval);
}

// Domain List Management
async function loadDomainLists() {
    try {
        const whitelistRes = await fetch(`${API_URL}/whitelist`);
        const whitelistData = await whitelistRes.json();
        whitelist = whitelistData.domains || [];

        const blacklistRes = await fetch(`${API_URL}/blacklist`);
        const blacklistData = await blacklistRes.json();
        blacklist = blacklistData.domains || [];

        renderDomainList();
    } catch (e) {
        console.error('Error loading domain lists:', e);
    }
}

function renderDomainList() {
    const container = document.querySelector('.domain-list');
    const domains = currentListType === 'whitelist' ? whitelist : blacklist;

    if (domains.length === 0) {
        container.innerHTML = '<p style="color: var(--text-secondary); padding: 1rem;">No domains added yet.</p>';
        return;
    }

    container.innerHTML = domains.map(domain => `
        <div style="display: flex; justify-content: space-between; align-items: center; padding: 0.75rem; background: var(--bg-dark); border-radius: 0.5rem; margin-bottom: 0.5rem;">
            <span style="color: var(--text-primary); font-family: monospace;">${domain}</span>
            <button class="btn-sm btn-danger" onclick="removeDomain('${domain}')">
                <i class="fa-solid fa-trash"></i>
            </button>
        </div>
    `).join('');
}

async function addDomain() {
    const input = document.querySelector('.input-group input');
    const domain = input.value.trim().toLowerCase();

    if (!domain) {
        showNotification('Please enter a domain', 'error');
        return;
    }

    try {
        const endpoint = currentListType === 'whitelist' ? 'whitelist/add' : 'blacklist/add';
        const response = await fetch(`${API_URL}/${endpoint}`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ domain })
        });

        const result = await response.json();

        if (result.success) {
            showNotification(result.message, 'success');
            input.value = '';
            await loadDomainLists();
        } else {
            showNotification(result.message, 'error');
        }
    } catch (e) {
        console.error('Error adding domain:', e);
        showNotification('Failed to add domain', 'error');
    }
}

async function removeDomain(domain) {
    try {
        const endpoint = currentListType === 'whitelist' ? 'whitelist/remove' : 'blacklist/remove';
        const response = await fetch(`${API_URL}/${endpoint}`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ domain })
        });

        const result = await response.json();

        if (result.success) {
            showNotification(result.message, 'success');
            await loadDomainLists();
        } else {
            showNotification(result.message, 'error');
        }
    } catch (e) {
        console.error('Error removing domain:', e);
        showNotification('Failed to remove domain', 'error');
    }
}

function switchListType(type, element) {
    currentListType = type;
    document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
    if (element) {
        element.classList.add('active');
    } else if (window.event && window.event.target) {
        window.event.target.classList.add('active');
    }
    renderDomainList();
}

// Event Listeners
startBtn.addEventListener('click', startMonitoring);
stopBtn.addEventListener('click', stopMonitoring);

// Simulate Attack Button
const simulateBtn = document.getElementById('simulate-btn');
if (simulateBtn) {
    simulateBtn.addEventListener('click', async () => {
        try {
            if (!isRunning) {
                await startMonitoring();
            }
            await fetch(`${API_URL}/simulate`, { method: 'POST' });
            setTimeout(() => fetchData(), 500);
            showNotification('Attack simulation generated!', 'success');
        } catch (e) {
            console.error('Simulate error:', e);
            showNotification('Failed to simulate attack', 'error');
        }
    });
}

// Reset Data Button
const resetBtn = document.getElementById('reset-btn');
if (resetBtn) {
    resetBtn.addEventListener('click', async () => {
        if (confirm('Are you sure you want to reset all data? This cannot be undone.')) {
            try {
                await fetch(`${API_URL}/reset`, { method: 'POST' });
                currentLogs = [];

                // Clear charts
                if (trafficChart) {
                    trafficChart.data.labels = [];
                    trafficChart.data.datasets[0].data = [];
                    trafficChart.update();
                }
                if (riskChart) {
                    riskChart.data.datasets[0].data = [0, 0, 0];
                    riskChart.update();
                }
                if (queryTypesChart) {
                    queryTypesChart.data.datasets[0].data = [0, 0, 0, 0, 0];
                    queryTypesChart.update();
                }

                // Force UI updates
                document.getElementById('total-queries').innerText = '0';
                document.getElementById('suspicious-queries').innerText = '0';
                document.getElementById('qpm-value').innerText = '0';
                document.getElementById('nxdomain-count').innerText = '0';

                fetchData();
                showNotification('Data reset successfully!', 'success');
            } catch (e) {
                console.error('Reset error:', e);
                showNotification('Failed to reset data', 'error');
            }
        }
    });
}

// Export CSV Button - Saves to reports folder AND downloads
const exportBtn = document.getElementById('export-btn');
if (exportBtn) {
    exportBtn.addEventListener('click', async () => {
        try {
            const statsRes = await fetch(`${API_URL}/stats`);
            const stats = await statsRes.json();
            const logsRes = await fetch(`${API_URL}/logs`);
            const logs = await logsRes.json();

            const csvContent = generateProfessionalCSVReport(stats, logs);

            // Save to reports folder on server
            try {
                const saveResponse = await fetch(`${API_URL}/export-to-file`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ csvContent })
                });

                const saveResult = await saveResponse.json();

                if (saveResult.success) {
                    showNotification(`✅ Saved to: reports/${saveResult.filename}`, 'success');
                }
            } catch (e) {
                console.log('Server save failed, downloading only');
            }

            // Also download to browser
            const blob = new Blob([csvContent], { type: 'text/plain;charset=utf-8;' });
            const link = document.createElement('a');
            const timestamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, -5);
            const filename = `DNScope_Professional_Report_${timestamp}.txt`;

            link.href = URL.createObjectURL(blob);
            link.download = filename;
            link.style.display = 'none';
            document.body.appendChild(link);
            link.click();
            document.body.removeChild(link);
        } catch (e) {
            console.error('Export error:', e);
            showNotification('Failed to export report', 'error');
        }
    });
}

// Export HTML Report Button
const exportHtmlBtn = document.getElementById('export-html-btn');
if (exportHtmlBtn) {
    exportHtmlBtn.addEventListener('click', async () => {
        try {
            const statsRes = await fetch(`${API_URL}/stats`);
            const stats = await statsRes.json();
            const logsRes = await fetch(`${API_URL}/logs`);
            const logs = await logsRes.json();

            const htmlContent = generateProfessionalHTMLReport(stats, logs);

            const blob = new Blob([htmlContent], { type: 'text/html;charset=utf-8;' });
            const link = document.createElement('a');
            const timestamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, -5);
            const filename = `DNScope_Professional_Report_${timestamp}.html`;

            link.href = URL.createObjectURL(blob);
            link.download = filename;
            link.style.display = 'none';
            document.body.appendChild(link);
            link.click();
            document.body.removeChild(link);
            showNotification('HTML Report exported successfully!', 'success');
        } catch (e) {
            console.error('HTML Export error:', e);
            showNotification('Failed to export HTML report', 'error');
        }
    });
}

// Screenshot Button
const screenshotBtn = document.getElementById('screenshot-btn');
if (screenshotBtn) {
    screenshotBtn.addEventListener('click', async () => {
        try {
            showNotification('Capturing dashboard...', 'info');

            const dashboardView = document.getElementById('dashboard-view');
            const canvas = await html2canvas(dashboardView, {
                backgroundColor: '#0b1120',
                scale: 2,
                logging: false,
                useCORS: true
            });

            canvas.toBlob((blob) => {
                const link = document.createElement('a');
                const timestamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, -5);
                const filename = `DNScope_Dashboard_${timestamp}.png`;

                link.href = URL.createObjectURL(blob);
                link.download = filename;
                link.style.display = 'none';
                document.body.appendChild(link);
                link.click();
                document.body.removeChild(link);

                showNotification(`Screenshot saved: ${filename}`, 'success');
            });
        } catch (e) {
            console.error('Screenshot error:', e);
            showNotification('Failed to capture screenshot', 'error');
        }
    });
}

// Upload PCAP Button
const uploadBtn = document.getElementById('upload-btn');
if (uploadBtn) {
    uploadBtn.addEventListener('click', () => {
        const fileInput = document.createElement('input');
        fileInput.type = 'file';
        fileInput.accept = '.pcap,.pcapng,.cap';
        fileInput.style.display = 'none';

        fileInput.addEventListener('change', async (e) => {
            const file = e.target.files[0];
            if (!file) return;

            try {
                showNotification(`Uploading ${file.name}...`, 'info');

                const formData = new FormData();
                formData.append('pcap', file);

                const response = await fetch(`${API_URL}/upload-pcap`, {
                    method: 'POST',
                    body: formData
                });

                const result = await response.json();

                if (result.success) {
                    showNotification(`PCAP uploaded! Processed ${result.packets || 0} packets`, 'success');
                    setTimeout(() => fetchData(), 1000);
                } else {
                    showNotification(result.message || 'Upload failed', 'error');
                }
            } catch (e) {
                console.error('Upload error:', e);
                showNotification('Failed to upload PCAP file', 'error');
            }
        });

        document.body.appendChild(fileInput);
        fileInput.click();
        document.body.removeChild(fileInput);
    });
}

// Generate Professional CSV Report
function generateProfessionalCSVReport(stats, logs) {
    const timestamp = new Date().toLocaleString();
    const reportDate = new Date().toLocaleDateString();
    const reportTime = new Date().toLocaleTimeString();
    let csv = '';

    csv += '================================================================================\n';
    csv += '                    DNScope DNS Tunnel Detection Report\n';
    csv += '                         Professional Security Analysis\n';
    csv += '================================================================================\n';
    csv += `Report Generated: ${timestamp}\n`;
    csv += `Analysis Period: Real-time Monitoring\n`;
    csv += `Report Type: Comprehensive DNS Traffic Analysis\n`;
    csv += '================================================================================\n\n';

    csv += '=== EXECUTIVE SUMMARY ===\n';
    const threatRate = stats.total_queries > 0 ? ((stats.suspicious_queries / stats.total_queries) * 100).toFixed(2) : 0;
    const riskLevel = threatRate > 10 ? 'HIGH' : threatRate > 5 ? 'MEDIUM' : 'LOW';
    csv += `Overall Risk Level:,${riskLevel}\n`;
    csv += `Total DNS Queries Analyzed:,${stats.total_queries}\n`;
    csv += `Suspicious Activities Detected:,${stats.suspicious_queries}\n`;
    csv += `Threat Detection Rate:,${threatRate}%\n`;
    csv += `Failed DNS Lookups (NXDOMAIN):,${stats.nxdomain_count || 0}\n`;
    csv += `Current Query Rate (QPM):,${stats.qpm}\n`;
    csv += '\n';

    csv += '=== RISK ASSESSMENT ===\n';
    csv += 'Risk Category,Count,Percentage\n';
    const highRisk = logs.filter(l => l.score >= 70).length;
    const mediumRisk = logs.filter(l => l.score >= 40 && l.score < 70).length;
    const lowRisk = logs.filter(l => l.score < 40).length;
    const total = logs.length || 1;
    csv += `High Risk (Score >= 70),${highRisk},${((highRisk / total) * 100).toFixed(2)}%\n`;
    csv += `Medium Risk (Score 40-69),${mediumRisk},${((mediumRisk / total) * 100).toFixed(2)}%\n`;
    csv += `Low Risk (Score < 40),${lowRisk},${((lowRisk / total) * 100).toFixed(2)}%\n`;
    csv += '\n';

    csv += '=== KEY STATISTICS ===\n';
    csv += 'Metric,Value\n';
    csv += `Total Queries,${stats.total_queries}\n`;
    csv += `Suspicious Queries,${stats.suspicious_queries}\n`;
    csv += `Safe Queries,${stats.total_queries - stats.suspicious_queries}\n`;
    csv += `NXDOMAIN Count,${stats.nxdomain_count || 0}\n`;
    csv += `Current QPM,${stats.qpm}\n`;
    csv += `Threat Detection Rate,${threatRate}%\n`;
    csv += `Unique Domains Queried,${stats.top_domains ? stats.top_domains.length : 0}\n`;
    csv += '\n';

    if (stats.query_types && Object.keys(stats.query_types).length > 0) {
        csv += '=== QUERY TYPES DISTRIBUTION ===\n';
        csv += 'Query Type,Count,Percentage\n';
        const totalQueries = stats.total_queries || 1;
        Object.entries(stats.query_types)
            .sort((a, b) => b[1] - a[1])
            .forEach(([type, count]) => {
                const percentage = ((count / totalQueries) * 100).toFixed(2);
                csv += `${type},${count},${percentage}%\n`;
            });
        csv += '\n';
    }

    if (stats.top_domains && stats.top_domains.length > 0) {
        csv += '=== TOP QUERIED DOMAINS ===\n';
        csv += 'Rank,Domain,Query Count,Percentage\n';
        const totalQueries = stats.total_queries || 1;
        stats.top_domains.forEach(([domain, count], index) => {
            const percentage = ((count / totalQueries) * 100).toFixed(2);
            csv += `${index + 1},"${domain}",${count},${percentage}%\n`;
        });
        csv += '\n';
    }

    const suspiciousLogs = logs.filter(l => l.status === 'Suspicious');
    if (suspiciousLogs.length > 0) {
        csv += '=== THREAT DETECTION SUMMARY ===\n';
        csv += `Total Threats Detected: ${suspiciousLogs.length}\n`;
        csv += '\n';

        const threatReasons = {};
        suspiciousLogs.forEach(log => {
            const reason = log.reason || 'Unknown';
            threatReasons[reason] = (threatReasons[reason] || 0) + 1;
        });

        csv += 'Threat Type,Occurrences\n';
        Object.entries(threatReasons)
            .sort((a, b) => b[1] - a[1])
            .forEach(([reason, count]) => {
                csv += `"${reason}",${count}\n`;
            });
        csv += '\n';
    }

    const criticalAlerts = logs.filter(l => l.score >= 70);
    if (criticalAlerts.length > 0) {
        csv += '=== CRITICAL ALERTS (HIGH RISK) ===\n';
        csv += 'ID,Timestamp,Domain,Risk Score,Entropy,Detection Reason\n';
        criticalAlerts.forEach(log => {
            const domain = `"${(log.domain || '').replace(/"/g, '""')}"`;
            const reason = `"${(log.reason || '').replace(/"/g, '""')}"`;
            csv += `${log.id},${log.timestamp},${domain},${log.score || 0},${log.entropy || 0},${reason}\n`;
        });
        csv += '\n';
    }

    csv += '=== DETAILED DNS TRAFFIC LOGS ===\n';
    csv += 'ID,Timestamp,Source IP,Destination IP,Query Type,Domain,Status,Entropy,Risk Score,Detection Reason\n';

    logs.forEach(log => {
        const domain = `"${(log.domain || '').replace(/"/g, '""')}"`;
        const reason = `"${(log.reason || 'Normal Traffic').replace(/"/g, '""')}"`;
        csv += `${log.id},${log.timestamp},${log.source || 'Unknown'},${log.destination || 'Unknown'},${log.type || 'A'},${domain},${log.status || 'Safe'},${log.entropy || 0},${log.score || 0},${reason}\n`;
    });
    csv += '\n';

    if (suspiciousLogs.length > 0) {
        csv += '=== SUSPICIOUS QUERIES DETAILED ANALYSIS ===\n';
        csv += 'ID,Timestamp,Source IP,Domain,Entropy,Risk Score,Detection Reason\n';
        suspiciousLogs.forEach(log => {
            const domain = `"${(log.domain || '').replace(/"/g, '""')}"`;
            const reason = `"${(log.reason || '').replace(/"/g, '""')}"`;
            csv += `${log.id},${log.timestamp},${log.source || 'Unknown'},${domain},${log.entropy || 0},${log.score || 0},${reason}\n`;
        });
        csv += '\n';
    }

    csv += '=== SECURITY RECOMMENDATIONS ===\n';
    if (suspiciousLogs.length > 0) {
        csv += `1. Investigate ${suspiciousLogs.length} suspicious DNS queries immediately\n`;
        csv += `2. Review source IPs for suspicious queries\n`;
        csv += `3. Consider blocking domains with high entropy scores\n`;
        csv += `4. Monitor for DNS tunneling patterns\n`;
        csv += `5. Implement additional network segmentation if needed\n`;
    } else {
        csv += `1. No immediate threats detected\n`;
        csv += `2. Continue monitoring DNS traffic\n`;
        csv += `3. Maintain current security posture\n`;
        csv += `4. Review logs periodically for anomalies\n`;
    }
    csv += '\n';

    csv += '================================================================================\n';
    csv += '=== END OF REPORT ===\n';
    csv += '================================================================================\n';
    csv += `DNScope v1.0 - DNS Tunnel Detection System\n`;
    csv += `Report Generated By: DNScope Security Platform\n`;
    csv += `Total Entries: ${logs.length}\n`;
    csv += `Suspicious Entries: ${suspiciousLogs.length}\n`;
    csv += `Analysis Date: ${reportDate}\n`;
    csv += `Analysis Time: ${reportTime}\n`;
    csv += '================================================================================\n';
    csv += '\n';
    csv += 'This report is confidential and intended for authorized personnel only.\n';
    csv += 'For questions or concerns, contact your security team.\n';

    return csv;
}

// Generate Professional HTML Report
function generateProfessionalHTMLReport(stats, logs) {
    const reportDate = new Date().toLocaleDateString('en-GB', { day: '2-digit', month: 'short', year: 'numeric' }).replace(/ /g, '-');
    const suspiciousLogs = logs.filter(l => l.status === 'Suspicious');
    const threatRate = stats.total_queries > 0 ? ((stats.suspicious_queries / stats.total_queries) * 100).toFixed(2) : 0;

    // Prepare log data for the top 4 table
    let criticalLogsHTML = '';
    const topLogs = suspiciousLogs.length > 0 ? suspiciousLogs.slice(0, 4) : logs.slice(0, 4);
    if (topLogs.length === 0) {
        criticalLogsHTML = '<tr><td colspan="4">No logs available for analysis.</td></tr>';
    } else {
        topLogs.forEach(log => {
            const domainText = log.domain.substring(0, 45) + (log.domain.length > 45 ? '...' : '');
            const safeDomainText = domainText.replace(/</g, "&lt;").replace(/>/g, "&gt;");
            const scoreClass = log.score > 50 ? 'danger-text' : (log.score > 0 ? 'warn-text' : 'safe-text');
            criticalLogsHTML += `
                <tr>
                    <td class="${scoreClass}">${log.score || 0}</td>
                    <td style="font-family: monospace;">${safeDomainText}</td>
                    <td>${log.source || 'Unknown'}</td>
                    <td>${log.reason || 'Normal Activity'}</td>
                </tr>
            `;
        });
    }

    // Chart Data Generation
    const queryTypes = stats.query_types || {};
    let queryTypeLabels = '';
    let queryTypeData = '';
    if (Object.keys(queryTypes).length > 0) {
        queryTypeLabels = Object.keys(queryTypes).map(t => `'${t}'`).join(', ');
        queryTypeData = Object.values(queryTypes).join(', ');
    } else {
        queryTypeLabels = "'A', 'AAAA'";
        queryTypeData = "50, 50";
    }

    // Recommendations Generation
    let recommendationsHTML = '';
    if (suspiciousLogs.length > 0) {
        recommendationsHTML = `
            <li style="color: #ef4444;">Extensively review incident reports for ${suspiciousLogs.length} anomalies detected.</li>
            <li>Document and assess how the team addressed each step on response protocols.</li>
            <li>Analyze query entropy values greater than 4.1 for tunneling payloads.</li>
        `;
    } else {
        recommendationsHTML = `
            <li class="safe-text">Extensively review incident response metrics. No current threats.</li>
            <li>Document and assess how the team addressed overall network load distribution.</li>
        `;
    }

    let html = `
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>One Pager Cyber Security Incident Management Report</title>
        <!-- Adding Chart.js for the graphs in the report -->
        <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
        <style>
            @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;600;700&display=swap');
            body { 
                font-family: 'Inter', sans-serif; 
                background-color: #0b1120; 
                color: #e2e8f0; 
                line-height: 1.5; 
                padding: 2rem; 
                max-width: 1000px; 
                margin: 0 auto; 
            }
            /* Glowing borders and dark gradient theme */
            .main-container {
                background: linear-gradient(180deg, #0f172a 0%, #0b1120 100%);
                border-radius: 20px;
                padding: 2rem;
                box-shadow: 0 0 20px rgba(45, 212, 191, 0.1);
            }
            .header { 
                display: flex; 
                align-items: center; 
                margin-bottom: 1.5rem; 
                border-bottom: 1px solid rgba(45, 212, 191, 0.2); 
                padding-bottom: 2rem;
            }
            .header-icon {
                width: 80px;
                height: 80px;
                border: 3px solid #2dd4bf;
                border-radius: 50%;
                display: flex;
                align-items: center;
                justify-content: center;
                margin-right: 1.5rem;
                box-shadow: 0 0 15px rgba(45, 212, 191, 0.5);
                position: relative;
            }
            .header-icon::before {
                content: '';
                position: absolute;
                width: 90px;
                height: 90px;
                border: 1px solid #0ea5e9;
                border-radius: 50%;
            }
            .header-icon svg { width: 40px; height: 40px; fill: none; stroke: #2dd4bf; stroke-width: 2; }
            .header-text h1 { margin: 0; font-size: 2rem; color: #f8fafc; text-transform: capitalize; }
            .header-text p { color: #94a3b8; font-size: 0.9rem; margin-top: 0.5rem; max-width: 700px; }
            
            .meta-bar {
                display: flex;
                justify-content: space-between;
                margin-bottom: 2rem;
            }
            .meta-box {
                background-color: a rgba(15, 23, 42, 0.8);
                border: 1px solid rgba(45, 212, 191, 0.3);
                padding: 0.5rem 1rem;
                border-radius: 4px;
                font-size: 0.9rem;
                color: #e2e8f0;
                font-weight: 600;
                background: #0f172a;
            }
            .meta-box span { color: #2dd4bf; margin-right: 5px; }

            .section-title {
                display: flex;
                align-items: center;
                font-weight: 600;
                color: #f8fafc;
                margin-top: 1.5rem;
                margin-bottom: 1rem;
            }
            .section-title::before {
                content: '';
                display: inline-block;
                width: 12px;
                height: 12px;
                border-radius: 50%;
                background-color: #2dd4bf;
                margin-right: 10px;
                box-shadow: 0 0 8px #2dd4bf;
            }
            /* A connecting line on the left */
            .content-wrapper {
                border-left: 2px solid rgba(45, 212, 191, 0.3);
                padding-left: 2rem;
                margin-left: 5px;
            }

            table { 
                width: 100%; border-collapse: collapse; margin-bottom: 2rem; 
                font-size: 0.85rem; background: rgba(15, 23, 42, 0.5);
            }
            th, td { 
                padding: 0.75rem; text-align: center; border: 1px solid rgba(45, 212, 191, 0.3); 
            }
            th { 
                font-weight: 600; color: #f8fafc; background: rgba(15, 23, 42, 0.8);
            }
            td { color: #cbd5e1; }
            
            .chart-section {
                display: flex;
                flex-wrap: wrap;
                gap: 2rem;
                justify-content: space-between;
                margin-top: 2rem;
            }
            .chart-container {
                flex: 1;
                min-width: 300px;
                background: rgba(15, 23, 42, 0.3);
                border: 1px solid rgba(45, 212, 191, 0.2);
                border-radius: 8px;
                padding: 1rem;
            }
            .chart-frame {
                height: 250px;
                position: relative;
            }
            .safe-text { color: #2dd4bf; }
            .warn-text { color: #f59e0b; }
            .danger-text { color: #ef4444; }

            ul { padding-left: 1rem; font-size: 0.85rem;}
            li { margin-bottom: 0.5rem; }
            .lesson-learned { background: rgba(15, 23, 42, 0.5); padding: 1rem; border-radius: 8px; border-left: 3px solid #2dd4bf; margin-top:2rem;}
        </style>
    </head>
    <body>
        <div class="main-container">
            <!-- Header -->
            <div class="header">
                <div class="header-icon">
                    <svg viewBox="0 0 24 24">
                        <path stroke-linecap="round" stroke-linejoin="round" d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z"/>
                    </svg>
                </div>
                <div class="header-text">
                    <h1>One Pager – DNS Tunneling Detection System Report</h1>
                    <p>This one-pager summarizes the DNS Tunneling Detection System developed to identify covert DNS-based communication and potential data exfiltration attempts within a monitored network environment. The system focuses on real-time DNS traffic analysis using metadata-driven detection techniques without deep packet inspection.</p>
                </div>
            </div>

            <div class="meta-bar">
                <div class="meta-box"><span>Company Name -</span> DNScope Analytics</div>
                <div class="meta-box"><span>Date -</span> ${reportDate}</div>
            </div>

            <!-- Comparative Analysis -->
            <div class="section-title">Comparative Analysis of Current Threat Traffic</div>
            <div class="content-wrapper">
                <table>
                    <thead>
                        <tr>
                            <th>Incidents Category</th>
                            <th>Threat Rate</th>
                            <th>Current Volume</th>
                            <th>Status Baseline</th>
                        </tr>
                    </thead>
                    <tbody>
                        <tr>
                            <td>Total DNS Queries</td>
                            <td class="safe-text">Analyzed</td>
                            <td>${stats.total_queries}</td>
                            <td>Monitoring Active</td>
                        </tr>
                        <tr>
                            <td>Suspicious Anomalies</td>
                            <td class="${stats.suspicious_queries > 0 ? 'danger-text' : 'safe-text'}">${threatRate}% (Detected)</td>
                            <td>${stats.suspicious_queries}</td>
                            <td>Threat Analysis</td>
                        </tr>
                        <tr>
                            <td>Safe Activity</td>
                            <td class="safe-text">${(100 - parseFloat(threatRate)).toFixed(2)}% (Normal)</td>
                            <td>${stats.total_queries - stats.suspicious_queries}</td>
                            <td>Verified Secure</td>
                        </tr>
                        <tr>
                            <td>NXDOMAIN Failures</td>
                            <td class="warn-text">Rate Analysis</td>
                            <td>${stats.nxdomain_count || 0}</td>
                            <td>Lookup Integrity</td>
                        </tr>
                    </tbody>
                </table>
            </div>

            <!-- Incident Team / Details -->
            <div class="section-title">Critical DNS Threat Logs (Top 4)</div>
            <div class="content-wrapper">
                <table>
                    <thead>
                        <tr>
                            <th>Risk Score</th>
                            <th>Target Domain</th>
                            <th>Source IP</th>
                            <th>Detection Reason</th>
                        </tr>
                    </thead>
                    <tbody>
                        ${criticalLogsHTML}
                    </tbody>
                </table>
            </div>

            <!-- Charts Section -->
            <div style="display: flex; justify-content: space-between;">
                <div class="section-title" style="flex:1;">Query Types Distribution</div>
                <div class="section-title" style="flex:1;">Detailed Traffic Overview</div>
            </div>
            
            <div class="content-wrapper" style="border-left: none; padding-left:0; margin-left: 0;">
                <div class="chart-section" style="margin-top: 0;">
                    <div class="chart-container">
                        <div class="chart-frame">
                            <canvas id="doughnutChart"></canvas>
                        </div>
                    </div>
                    <div class="chart-container">
                        <div class="chart-frame">
                            <canvas id="barChart"></canvas>
                        </div>
                    </div>
                </div>
            </div>

            <div class="lesson-learned">
                <strong style="color: #f8fafc; font-size: 0.9rem;">Lessons Learned & Recommendations:</strong>
                <ul style="margin-top: 0.5rem; margin-bottom: 0;">
                    ${recommendationsHTML}
                </ul>
            </div>
        </div>

        <script>
            // Initialize charts via Chart.js
            window.onload = function() {
                // Doughnut Chart (Query Types)
                const ctx1 = document.getElementById('doughnutChart').getContext('2d');
                new Chart(ctx1, {
                    type: 'doughnut',
                    data: {
                        labels: [${queryTypeLabels}],
                        datasets: [{
                            data: [${queryTypeData}],
                            backgroundColor: ['#2dd4bf', '#0ea5e9', '#6366f1', '#a855f7', '#ec4899', '#f43f5e'],
                            borderWidth: 0,
                            hoverOffset: 4
                        }]
                    },
                    options: {
                        responsive: true,
                        maintainAspectRatio: false,
                        plugins: {
                            legend: { position: 'right', labels: { color: '#e2e8f0', font: {family: 'Inter'} } }
                        },
                        cutout: '60%'
                    }
                });

                // Bar Chart 
                const ctx2 = document.getElementById('barChart').getContext('2d');
                new Chart(ctx2, {
                    type: 'bar',
                    data: {
                        labels: ['Total Queries', 'Safe Traffic', 'Suspicious', 'Missed (NX)'],
                        datasets: [{
                            label: 'Metrics',
                            data: [${stats.total_queries}, ${stats.total_queries - stats.suspicious_queries}, ${stats.suspicious_queries}, ${stats.nxdomain_count || 0}],
                            backgroundColor: ['#0ea5e9', '#2dd4bf', '#ef4444', '#f59e0b'],
                            borderWidth: 0
                        }]
                    },
                    options: {
                        responsive: true,
                        maintainAspectRatio: false,
                        plugins: {
                            legend: { display: false }
                        },
                        scales: {
                            y: { grid: { color: 'rgba(255,255,255,0.05)' }, ticks: { color: '#94a3b8' } },
                            x: { grid: { display: false }, ticks: { color: '#94a3b8' } }
                        }
                    }
                });
            };
        </script>
    </body>
    </html>
    `;

    return html;
}

// Notification function
function showNotification(message, type = 'info') {
    const notification = document.createElement('div');
    notification.className = 'alert-popup';
    notification.style.borderLeftColor = type === 'success' ? '#2dd4bf' : '#ef4444';
    notification.innerHTML = `
        <div class="icon"><i class="fa-solid fa-${type === 'success' ? 'check-circle' : 'exclamation-circle'}"></i></div>
        <div class="content">
            <h4>${message}</h4>
        </div>
    `;
    popupContainer.appendChild(notification);
    setTimeout(() => {
        notification.style.opacity = '0';
        setTimeout(() => notification.remove(), 300);
    }, 3000);
}

// Init
initCharts();
updateUIState();

// Expose for console access
window.simulateAttack = async () => {
    await fetch(`${API_URL}/simulate`, { method: 'POST' });
    fetchData();
};

window.addDomain = addDomain;
window.removeDomain = removeDomain;
window.switchListType = switchListType;
window.setLogFilter = setLogFilter;
window.applyFilters = applyFilters;
window.resetFilters = resetFilters;
window.viewLogDetails = viewLogDetails;
window.closeModal = closeModal;
