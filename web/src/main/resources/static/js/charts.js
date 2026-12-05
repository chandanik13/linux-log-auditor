const REFRESH_INTERVAL_MS = 5000;
const chartRegistry = {};

document.addEventListener('DOMContentLoaded', () => {
    const isDashboard = document.getElementById('liveDashboardRoot') !== null;
    const hasAnyChart = [
        'loginTimelineChart',
        'suspiciousIpChart',
        'outcomeRatioChart',
        'riskBreakdownChart'
    ].some(id => document.getElementById(id) !== null);

    if (typeof Chart !== 'undefined') {
        Chart.defaults.color = '#94a3b8';
        Chart.defaults.borderColor = 'rgba(30, 45, 74, 0.8)';
        Chart.defaults.font.family = "'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif";
    }

    if (isDashboard) {
        refreshDashboard();
        window.setInterval(refreshDashboard, REFRESH_INTERVAL_MS);
    } else if (hasAnyChart) {
        refreshAnalyticsPage();
        window.setInterval(refreshAnalyticsPage, REFRESH_INTERVAL_MS);
    }
});

async function refreshDashboard() {
    try {
        const [summaryResp, eventsResp, ipsResp] = await Promise.all([
            fetch('/api/security/summary', { credentials: 'same-origin', headers: { 'Accept': 'application/json' } }),
            fetch('/api/security/events?limit=8', { credentials: 'same-origin', headers: { 'Accept': 'application/json' } }),
            fetch('/api/security/suspicious-ips', { credentials: 'same-origin', headers: { 'Accept': 'application/json' } })
        ]);

        if (!summaryResp.ok || !eventsResp.ok || !ipsResp.ok) {
            throw new Error(`API returned status ${summaryResp.status}/${eventsResp.status}/${ipsResp.status}`);
        }

        const summary = await summaryResp.json();
        const events = await eventsResp.json();
        const ipsPayload = await ipsResp.json();

        updateDashboardKpis(summary);
        updateFlaggedIpsTable(ipsPayload);
        updateRecentEventsTable(events);
        updateDashboardCharts(summary, ipsPayload);
        setLiveSyncState(true, summary.statusMessage, summary.lastUpdated, summary.emptyLog);
    } catch (err) {
        console.error('Dashboard refresh failed:', err);
        setLiveSyncState(false, 'Unable to reach /api/security endpoints. Retrying every 5 seconds...', null, false);
    }
}

async function refreshAnalyticsPage() {
    try {
        const response = await fetch('/analytics/data', {
            credentials: 'same-origin',
            headers: { 'Accept': 'application/json' }
        });
        if (!response.ok) {
            throw new Error(`Analytics API returned ${response.status}`);
        }
        const data = await response.json();
        upsertTimelineChart(data.timelineLabels, data.timelineFailed, data.timelineSuccess);
        upsertSuspiciousIpChart(
            data.ipLabels,
            data.ipFailedCounts,
            data.ipSuccessCounts,
            data.ipSuspiciousFlags,
            data.threshold
        );
        upsertOutcomeRatioChart(data.totalFailed, data.totalSuccess);
        upsertRiskBreakdownChart(data.riskCounts);
    } catch (err) {
        console.error('Analytics refresh failed:', err);
    }
}

function updateDashboardKpis(summary) {
    setText('kpiFailedLogins', summary.totalFailedLogins);
    setText('kpiSuspiciousIps', summary.suspiciousIpCount);
    setText('kpiSuccessfulLogins', summary.totalSuccessfulLogins);
    setText('kpiThreshold', `${summary.threshold}+ failed attempts`);
    setText('reportSummaryFailed', summary.totalFailedLogins);
    setText('reportSummarySuccess', summary.totalSuccessfulLogins);
    setText('reportSummarySuspicious', summary.suspiciousIpCount);
}

function updateFlaggedIpsTable(ipsPayload) {
    const tbody = document.getElementById('flaggedIpsTableBody');
    if (!tbody) {
        return;
    }

    const rows = ipsPayload.allIpSummaries || [];
    const threshold = ipsPayload.threshold || 5;
    tbody.replaceChildren();

    if (rows.length === 0) {
        const emptyRow = document.createElement('tr');
        const cell = document.createElement('td');
        cell.colSpan = 5;
        cell.className = 'text-center text-secondary py-3';
        cell.textContent = 'No SSH IP activity recorded yet.';
        emptyRow.appendChild(cell);
        tbody.appendChild(emptyRow);
        return;
    }

    rows.forEach(ip => {
        const tr = document.createElement('tr');

        const tdIp = document.createElement('td');
        tdIp.className = 'mono fw-semibold text-white';
        tdIp.textContent = ip.ipAddress;

        const tdFailed = document.createElement('td');
        const failedSpan = document.createElement('span');
        failedSpan.className = `fw-bold ${ip.failedAttempts >= threshold ? 'text-danger' : 'text-secondary'}`;
        failedSpan.textContent = ip.failedAttempts;
        tdFailed.appendChild(failedSpan);

        const tdSuccess = document.createElement('td');
        const successSpan = document.createElement('span');
        successSpan.className = `fw-semibold ${ip.successfulAttempts > 0 ? 'text-success' : 'text-muted'}`;
        successSpan.textContent = ip.successfulAttempts;
        tdSuccess.appendChild(successSpan);

        const tdRisk = document.createElement('td');
        tdRisk.appendChild(createRiskPill(ip.riskLevel));

        const tdStatus = document.createElement('td');
        tdStatus.className = 'small text-secondary';
        tdStatus.textContent = ip.blockingStatus;

        tr.append(tdIp, tdFailed, tdSuccess, tdRisk, tdStatus);
        tbody.appendChild(tr);
    });
}

function updateRecentEventsTable(events) {
    const tbody = document.getElementById('recentEventsTableBody');
    if (!tbody) {
        return;
    }

    tbody.replaceChildren();
    if (!Array.isArray(events) || events.length === 0) {
        const emptyRow = document.createElement('tr');
        const cell = document.createElement('td');
        cell.colSpan = 7;
        cell.className = 'text-center text-secondary py-3';
        cell.textContent = 'No recent SSH authentication events found.';
        emptyRow.appendChild(cell);
        tbody.appendChild(emptyRow);
        return;
    }

    events.forEach(ev => {
        const tr = document.createElement('tr');

        const tdTime = document.createElement('td');
        tdTime.className = 'mono small text-secondary';
        tdTime.textContent = ev.timestamp;

        const tdOutcome = document.createElement('td');
        const pill = document.createElement('span');
        pill.className = `status-pill ${ev.outcome === 'FAILED' ? 'pill-red' : 'pill-green'}`;
        const dot = document.createElement('span');
        dot.className = 'status-dot';
        const label = document.createElement('span');
        label.textContent = ev.outcome;
        pill.append(dot, label);
        tdOutcome.appendChild(pill);

        const tdType = document.createElement('td');
        tdType.className = 'small text-white';
        tdType.textContent = ev.eventType;

        const tdMethod = document.createElement('td');
        tdMethod.className = 'mono small text-info';
        tdMethod.textContent = ev.authMethod;

        const tdUser = document.createElement('td');
        tdUser.className = 'mono text-white';
        tdUser.textContent = ev.username;

        const tdIp = document.createElement('td');
        tdIp.className = 'mono text-info';
        tdIp.textContent = ev.ipAddress;

        const tdPort = document.createElement('td');
        tdPort.className = 'mono text-secondary';
        tdPort.textContent = ev.port > 0 ? String(ev.port) : '-';

        tr.append(tdTime, tdOutcome, tdType, tdMethod, tdUser, tdIp, tdPort);
        tbody.appendChild(tr);
    });
}

function updateDashboardCharts(summary, ipsPayload) {
    if (typeof Chart === 'undefined') {
        return;
    }
    upsertTimelineChart(summary.timelineLabels || [], summary.timelineFailed || [], summary.timelineSuccess || []);

    const ipRows = ipsPayload.allIpSummaries || [];
    upsertSuspiciousIpChart(
        ipRows.map(ip => ip.ipAddress),
        ipRows.map(ip => ip.failedAttempts),
        ipRows.map(ip => ip.successfulAttempts),
        ipRows.map(ip => ip.suspicious),
        ipsPayload.threshold || 5
    );
}

function setLiveSyncState(ok, statusMessage, lastUpdated, isEmptyLog) {
    const badge = document.getElementById('liveSyncBadge');
    const statusText = document.getElementById('liveStatusText');
    const updatedEl = document.getElementById('liveLastUpdated');
    const warningBanner = document.getElementById('liveWarningBanner');
    const warningText = document.getElementById('liveWarningText');

    if (badge) {
        badge.className = `status-pill ${ok ? 'pill-green' : 'pill-red'}`;
        const label = badge.querySelector('span:last-child');
        if (label) {
            label.textContent = ok ? 'LIVE POLLING (5s)' : 'SYNC RETRYING';
        }
    }
    if (statusText && statusMessage) {
        statusText.textContent = statusMessage;
    }
    if (updatedEl && lastUpdated) {
        updatedEl.textContent = lastUpdated;
    }
    if (warningBanner && warningText) {
        if (!ok) {
            warningBanner.classList.remove('d-none');
            warningText.textContent = statusMessage || 'Unable to refresh live security metrics.';
        } else if (isEmptyLog) {
            warningBanner.classList.remove('d-none');
            warningText.textContent = statusMessage || 'Authentication log is currently empty.';
        } else {
            warningBanner.classList.add('d-none');
        }
    }
}

function createRiskPill(riskLevel) {
    const levelMap = {
        CRITICAL: { label: 'Critical', cls: 'pill-red' },
        HIGH: { label: 'High', cls: 'pill-amber' },
        MEDIUM: { label: 'Medium', cls: 'pill-blue' },
        LOW: { label: 'Low', cls: 'pill-green' }
    };
    const meta = levelMap[riskLevel] || { label: String(riskLevel || 'Low'), cls: 'pill-blue' };

    const pill = document.createElement('span');
    pill.className = `status-pill ${meta.cls}`;
    const dot = document.createElement('span');
    dot.className = 'status-dot';
    const text = document.createElement('span');
    text.textContent = meta.label;
    pill.append(dot, text);
    return pill;
}

function setText(id, value) {
    const el = document.getElementById(id);
    if (el !== null && value !== undefined && value !== null) {
        el.textContent = String(value);
    }
}

function upsertTimelineChart(labels, failed, success) {
    const canvas = document.getElementById('loginTimelineChart');
    if (!canvas) {
        return;
    }

    if (chartRegistry.timeline) {
        const chart = chartRegistry.timeline;
        chart.data.labels = labels;
        chart.data.datasets[0].data = failed;
        chart.data.datasets[1].data = success;
        chart.update('none');
        return;
    }

    chartRegistry.timeline = new Chart(canvas, {
        type: 'line',
        data: {
            labels: labels,
            datasets: [
                {
                    label: 'Failed Logins',
                    data: failed,
                    borderColor: '#ef4444',
                    backgroundColor: 'rgba(239, 68, 68, 0.16)',
                    borderWidth: 2.5,
                    tension: 0.35,
                    fill: true,
                    pointRadius: 4,
                    pointBackgroundColor: '#ef4444'
                },
                {
                    label: 'Successful Logins',
                    data: success,
                    borderColor: '#10b981',
                    backgroundColor: 'rgba(16, 185, 129, 0.14)',
                    borderWidth: 2.5,
                    tension: 0.35,
                    fill: true,
                    pointRadius: 4,
                    pointBackgroundColor: '#10b981'
                }
            ]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            interaction: { mode: 'index', intersect: false },
            plugins: {
                legend: { position: 'top', labels: { usePointStyle: true, padding: 16 } }
            },
            scales: {
                y: { beginAtZero: true, ticks: { precision: 0 }, grid: { color: 'rgba(30, 45, 74, 0.75)' } },
                x: { grid: { display: false } }
            }
        }
    });
}

function upsertSuspiciousIpChart(labels, failedCounts, successCounts, suspiciousFlags, threshold) {
    const canvas = document.getElementById('suspiciousIpChart');
    if (!canvas) {
        return;
    }

    const barColors = suspiciousFlags.map(isSuspicious =>
        isSuspicious ? 'rgba(239, 68, 68, 0.82)' : 'rgba(59, 130, 246, 0.78)'
    );
    const borderColors = suspiciousFlags.map(isSuspicious =>
        isSuspicious ? '#f87171' : '#60a5fa'
    );

    if (chartRegistry.suspiciousIp) {
        const chart = chartRegistry.suspiciousIp;
        chart.data.labels = labels;
        chart.data.datasets[0].data = failedCounts;
        chart.data.datasets[0].backgroundColor = barColors;
        chart.data.datasets[0].borderColor = borderColors;
        chart.data.datasets[1].data = successCounts;
        chart.update('none');
        return;
    }

    chartRegistry.suspiciousIp = new Chart(canvas, {
        type: 'bar',
        data: {
            labels: labels,
            datasets: [
                {
                    label: 'Failed Attempts',
                    data: failedCounts,
                    backgroundColor: barColors,
                    borderColor: borderColors,
                    borderWidth: 1,
                    borderRadius: 6
                },
                {
                    label: 'Successful Logins',
                    data: successCounts,
                    backgroundColor: 'rgba(16, 185, 129, 0.75)',
                    borderColor: '#34d399',
                    borderWidth: 1,
                    borderRadius: 6
                }
            ]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: { position: 'top', labels: { usePointStyle: true, padding: 16 } },
                tooltip: {
                    callbacks: {
                        afterBody: () => `Alert threshold: ${threshold} failed attempts`
                    }
                }
            },
            scales: {
                y: { beginAtZero: true, ticks: { precision: 0 }, grid: { color: 'rgba(30, 45, 74, 0.75)' } },
                x: { grid: { display: false } }
            }
        }
    });
}

function upsertOutcomeRatioChart(totalFailed, totalSuccess) {
    const canvas = document.getElementById('outcomeRatioChart');
    if (!canvas) {
        return;
    }

    if (chartRegistry.outcomeRatio) {
        chartRegistry.outcomeRatio.data.datasets[0].data = [totalFailed, totalSuccess];
        chartRegistry.outcomeRatio.update('none');
        return;
    }

    chartRegistry.outcomeRatio = new Chart(canvas, {
        type: 'doughnut',
        data: {
            labels: ['Failed Logins', 'Successful Logins'],
            datasets: [{
                data: [totalFailed, totalSuccess],
                backgroundColor: ['rgba(239, 68, 68, 0.85)', 'rgba(16, 185, 129, 0.85)'],
                borderColor: ['#111b31', '#111b31'],
                borderWidth: 3
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            cutout: '66%',
            plugins: {
                legend: { position: 'bottom', labels: { usePointStyle: true, padding: 16 } }
            }
        }
    });
}

function upsertRiskBreakdownChart(riskCounts) {
    const canvas = document.getElementById('riskBreakdownChart');
    if (!canvas) {
        return;
    }

    if (chartRegistry.riskBreakdown) {
        chartRegistry.riskBreakdown.data.datasets[0].data = riskCounts;
        chartRegistry.riskBreakdown.update('none');
        return;
    }

    chartRegistry.riskBreakdown = new Chart(canvas, {
        type: 'bar',
        data: {
            labels: ['Critical', 'High', 'Medium', 'Low'],
            datasets: [{
                label: 'IP Count',
                data: riskCounts,
                backgroundColor: [
                    'rgba(239, 68, 68, 0.85)',
                    'rgba(245, 158, 11, 0.85)',
                    'rgba(59, 130, 246, 0.85)',
                    'rgba(16, 185, 129, 0.85)'
                ],
                borderRadius: 6
            }]
        },
        options: {
            indexAxis: 'y',
            responsive: true,
            maintainAspectRatio: false,
            plugins: { legend: { display: false } },
            scales: {
                x: { beginAtZero: true, ticks: { precision: 0 }, grid: { color: 'rgba(30, 45, 74, 0.75)' } },
                y: { grid: { display: false } }
            }
        }
    });
}
