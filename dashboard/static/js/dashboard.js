/**
 * WirelessGuard AI – Dashboard JavaScript (Redesigned)
 * Multi-page SPA with Chart.js graphs, structured data tables,
 * formatted AI insights, and encryption analysis.
 */

/* ============================================================
   CONFIG & STATE
   ============================================================ */
const CFG = { refreshMs: 10000 };

let socket = null;
let charts = {};           // Chart.js instances by canvas id
let riskHistory = [];      // [{cycle, risk, findings, duration}]
let lastAnalysis = null;
let lastAlerts = [];
let analyticsLoaded = false;

/* ============================================================
   INIT
   ============================================================ */
document.addEventListener('DOMContentLoaded', () => {
    initNavigation();
    initSocketIO();
    initCharts();
    fetchAllData();
    setInterval(fetchAllData, CFG.refreshMs);
});

/* ============================================================
   NAVIGATION
   ============================================================ */
function initNavigation() {
    document.querySelectorAll('[data-page]').forEach(link => {
        link.addEventListener('click', e => {
            e.preventDefault();
            const page = link.getAttribute('data-page');
            showPage(page);
        });
    });
}

function showPage(pageId) {
    document.querySelectorAll('.page').forEach(p => p.classList.remove('active'));
    document.querySelectorAll('.nav-link').forEach(l => l.classList.remove('active'));

    const page = document.getElementById('page-' + pageId);
    if (page) page.classList.add('active');

    document.querySelectorAll(`.nav-link[data-page="${pageId}"]`).forEach(l => l.classList.add('active'));
    // Also handle card-link clicks
    document.querySelectorAll(`.card-link[data-page="${pageId}"]`).forEach(l => l.classList.add('active'));

    // Lazy-load analytics on first visit
    if (pageId === 'analytics' && !analyticsLoaded) {
        analyticsLoaded = true;
        fetchAnalyticsData();
    }
}

/* ============================================================
   SOCKET.IO
   ============================================================ */
function initSocketIO() {
    try {
        socket = io();
        socket.on('connect', () => setConnStatus(true));
        socket.on('disconnect', () => setConnStatus(false));
        socket.on('analysis_complete', () => fetchAllData());
        socket.on('new_alert', () => fetchAPI('/api/alerts').then(r => { if (r?.alerts) updateAlerts(r.alerts); }));
        socket.on('data_update', d => {
            if (d.analysis) updateAnalysis(d.analysis);
            if (d.alerts) updateAlerts(d.alerts);
            if (d.agent) updateSystem(null, d.agent, null);
        });
    } catch (e) {
        console.warn('SocketIO unavailable, polling only');
        setConnStatus(false);
    }
}

function setConnStatus(ok) {
    const dot = document.querySelector('.conn-dot');
    const txt = document.getElementById('statusText');
    dot.className = 'conn-dot ' + (ok ? 'connected' : 'disconnected');
    txt.textContent = ok ? 'Connected' : 'Disconnected';
}

/* ============================================================
   DATA FETCH
   ============================================================ */
async function fetchAPI(ep) {
    try {
        const r = await fetch(ep);
        return r.ok ? await r.json() : null;
    } catch { return null; }
}

async function fetchAllData() {
    const [analysis, alerts, agent, collectors, detector] = await Promise.all([
        fetchAPI('/api/analysis'),
        fetchAPI('/api/alerts'),
        fetchAPI('/api/agent'),
        fetchAPI('/api/collectors'),
        fetchAPI('/api/detector'),
    ]);

    if (analysis?.analysis) updateAnalysis(analysis.analysis);
    if (alerts?.alerts) updateAlerts(alerts.alerts);
    updateSystem(collectors?.collectors, agent?.agent, detector?.detector);

    document.getElementById('lastUpdate').textContent = new Date().toLocaleTimeString();
}

/* ============================================================
   UPDATE: Analysis  (Overview, AI Insights, Encryption pages)
   ============================================================ */
function updateAnalysis(a) {
    lastAnalysis = a;

    // ---- Risk banner ----
    const risk = a.risk_level || 'UNKNOWN';
    const banner = document.getElementById('riskBanner');
    banner.className = 'risk-banner risk-' + risk.toLowerCase();
    document.getElementById('riskLevel').textContent = risk;
    document.getElementById('riskSummary').textContent = a.executive_summary || 'No summary available';

    // ---- Metric cards ----
    const findings = a.findings || [];
    const networks = extractNetworks(a);
    const clients = extractClients(a);

    setText('apCount', networks.length);
    setText('apDetail', networks.length ? `${networks.filter(n => n.is_known).length} known` : 'Scanning...');
    setText('clientCount', clients.length);
    setText('clientDetail', clients.length ? `${clients.length} associated` : 'Detecting...');
    setText('alertCount', lastAlerts.length);
    setText('findingsCount', findings.length);
    setText('findingsDetail', findings.length ? severitySummary(findings) : 'Analyzing...');
    setText('cycleCount', a.cycle || '--');
    setText('cycleDetail', `${a.analysis_duration || 0}s · ${a.llm_used ? 'LLM' : 'Rules'}`);

    // ---- Nav alert badge ----
    const navBadge = document.getElementById('navAlertBadge');
    navBadge.textContent = lastAlerts.length;
    navBadge.style.display = lastAlerts.length > 0 ? '' : 'none';

    // ---- Overview: Recent alerts ----
    renderRecentAlerts(lastAlerts.slice(0, 5));

    // ---- Overview: Top recommendations ----
    renderTopRecs(a.recommendations || []);

    // ---- Overview: Encryption chart ----
    const encData = buildEncryptionData(networks);
    updateDoughnutChart('encryptionChartOverview', encData);

    // ---- Risk history ----
    riskHistory.push({
        cycle: a.cycle || riskHistory.length + 1,
        risk: riskToNum(risk),
        findings: findings.length,
        duration: a.analysis_duration || 0,
    });
    if (riskHistory.length > 30) riskHistory.shift();
    updateRiskHistoryChart();

    // ---- Devices page ----
    updateDevicesPage(networks, clients);

    // ---- Alerts page (findings) ----
    updateFindingsPage(findings);

    // ---- AI Insights page ----
    updateAIPage(a);

    // ---- Encryption page ----
    updateEncryptionPage(networks, findings);
}

/* ============================================================
   UPDATE: Alerts
   ============================================================ */
function updateAlerts(alerts) {
    lastAlerts = alerts || [];
    setText('alertCount', lastAlerts.length);
    const navBadge = document.getElementById('navAlertBadge');
    navBadge.textContent = lastAlerts.length;
    navBadge.style.display = lastAlerts.length > 0 ? '' : 'none';

    // Alerts page: severity counts
    const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
    lastAlerts.forEach(a => { const s = (a.severity || '').toUpperCase(); if (counts[s] !== undefined) counts[s]++; });
    setText('alertsCritical', counts.CRITICAL);
    setText('alertsHigh', counts.HIGH);
    setText('alertsMedium', counts.MEDIUM);
    setText('alertsLow', counts.LOW);
    setText('alertsPageSummary', `${lastAlerts.length} active alert${lastAlerts.length !== 1 ? 's' : ''}`);
    setText('alertDetail', lastAlerts.length ? severitySummaryAlerts(lastAlerts) : 'No alerts');

    // Full alerts list
    const c = document.getElementById('fullAlertsList');
    if (!lastAlerts.length) { c.innerHTML = '<div class="empty-state">No active alerts — all clear</div>'; return; }
    c.innerHTML = lastAlerts.map(renderAlertCard).join('');

    // Recent alerts on overview
    renderRecentAlerts(lastAlerts.slice(0, 5));
}

/* ============================================================
   UPDATE: System page
   ============================================================ */
function updateSystem(collectors, agent, detector) {
    if (collectors) {
        for (const [name, s] of Object.entries(collectors)) {
            const ids = { kismet: 'kismet', wireshark: 'wireshark', aircrack: 'aircrack' };
            const prefix = ids[name];
            if (!prefix) continue;

            const pill = document.getElementById(prefix + 'Pill');
            if (s.available) {
                pill.textContent = 'Active';
                pill.className = 'status-pill online';
            } else if (s.enabled) {
                pill.textContent = 'Unavailable';
                pill.className = 'status-pill offline';
            } else {
                pill.textContent = 'Disabled';
                pill.className = 'status-pill';
            }
            setText(prefix + 'Collections', s.total_collections || 0);
            setText(prefix + 'Duration', s.last_duration ? s.last_duration.toFixed(1) + 's' : '--');
            setText(prefix + 'Errors', s.error_count || 0);
        }
    }

    if (agent) {
        const pill = document.getElementById('agentPill');
        pill.textContent = agent.llm_available ? 'Online' : 'Offline';
        pill.className = 'status-pill ' + (agent.llm_available ? 'online' : 'offline');
        setText('sysLLMModel', agent.llm_model || '--');
        setText('sysLLMAvail', agent.llm_available ? 'Yes' : 'No');
        setText('sysCycles', agent.cycle_count || 0);
        setText('sysKnownDevices', agent.known_devices || 0);
        setText('sysKnownNetworks', agent.known_networks || 0);
        setText('sysMemoryEvents', agent.memory_events || 0);

        // Also update model badge on AI page
        const modelBadge = document.getElementById('modelBadge');
        if (agent.llm_model) modelBadge.textContent = agent.llm_model;

        const llmBadge = document.getElementById('llmBadge');
        llmBadge.className = 'badge-pill' + (agent.llm_available ? ' active' : '');
    }

    if (detector) {
        setText('detTotal', detector.total_anomalies || 0);
        setText('detScans', detector.total_scans || 0);
    }
}

/* ============================================================
   DEVICES PAGE
   ============================================================ */
function updateDevicesPage(networks, clients) {
    const known = networks.filter(n => n.is_known);
    const unknown = networks.filter(n => !n.is_known);

    setText('devTotalAPs', networks.length);
    setText('devTotalClients', clients.length);
    setText('devKnownNets', known.length);
    setText('devUnknownNets', unknown.length);
    setText('devicesSummary', `${networks.length} networks, ${clients.length} clients discovered`);

    // Networks table
    const ntb = document.getElementById('networksTableBody');
    if (!networks.length) {
        ntb.innerHTML = '<tr><td colspan="7" class="empty-state">No networks discovered yet</td></tr>';
    } else {
        ntb.innerHTML = networks.map(n => {
            const enc = n.encryption || n.privacy || 'Unknown';
            const encClass = encBadgeClass(enc);
            const signal = n.signal || n.power || '';
            const signalNum = parseInt(signal) || -100;
            const signalPct = Math.max(0, Math.min(100, (signalNum + 100) * 1.25));
            const signalColor = signalPct > 60 ? 'var(--green)' : signalPct > 30 ? 'var(--yellow)' : 'var(--red)';
            const statusClass = n.is_known ? 'status-known' : 'status-unknown';
            const statusText = n.is_known ? 'Known' : 'Unknown';

            return `<tr>
                <td><strong>${esc(n.ssid || n.essid || 'Hidden')}</strong></td>
                <td><code style="font-size:.72rem;color:var(--text-muted)">${esc(n.bssid || '')}</code></td>
                <td>${esc(String(n.channel || ''))}</td>
                <td><span class="enc-badge ${encClass}">${esc(enc)}</span></td>
                <td>
                    <span class="signal-bar" style="width:${signalPct}px;background:${signalColor}"></span>
                    ${signal ? signal + ' dBm' : '--'}
                </td>
                <td>${n.clients || '--'}</td>
                <td><span class="${statusClass}">${statusText}</span></td>
            </tr>`;
        }).join('');
    }

    // Client table
    const ctb = document.getElementById('clientsTableBody');
    if (!clients.length) {
        ctb.innerHTML = '<tr><td colspan="5" class="empty-state">No clients detected</td></tr>';
    } else {
        ctb.innerHTML = clients.map(c => `<tr>
            <td><code style="font-size:.72rem">${esc(c.client_mac || '')}</code></td>
            <td><code style="font-size:.72rem;color:var(--text-muted)">${esc(c.connected_to || '')}</code></td>
            <td>${c.signal || '--'}</td>
            <td>${c.packets || '--'}</td>
            <td>${(c.probing_for || []).map(p => `<span class="severity-tag low">${esc(p)}</span>`).join(' ') || '--'}</td>
        </tr>`).join('');
    }

    // Signal chart
    updateSignalChart(networks);

    // Search filter
    const searchInput = document.getElementById('networkSearch');
    searchInput.oninput = () => {
        const q = searchInput.value.toLowerCase();
        ntb.querySelectorAll('tr').forEach(tr => {
            tr.style.display = tr.textContent.toLowerCase().includes(q) ? '' : 'none';
        });
    };
}

/* ============================================================
   FINDINGS PAGE
   ============================================================ */
function updateFindingsPage(findings) {
    // Severity chart
    const sevCounts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
    findings.forEach(f => { const s = (f.severity || '').toUpperCase(); if (sevCounts[s] !== undefined) sevCounts[s]++; });
    updateFindingsSeverityChart(sevCounts);

    // Full findings list
    const c = document.getElementById('fullFindingsList');
    if (!findings.length) {
        c.innerHTML = '<div class="empty-state">No findings yet</div>';
        return;
    }
    c.innerHTML = findings.map(f => {
        const sev = (f.severity || 'info').toLowerCase();
        return `<div class="finding-card sev-${sev}">
            <div class="finding-top">
                <span class="severity-tag ${sev}">${f.severity || 'INFO'}</span>
                <span class="finding-type">${esc(f.type || 'Unknown')}</span>
            </div>
            <div class="finding-desc">${esc(f.description || '')}</div>
            ${f.recommendation ? `<div class="finding-rec"><i class="fas fa-lightbulb"></i> ${esc(f.recommendation)}</div>` : ''}
        </div>`;
    }).join('');
}

/* ============================================================
   AI INSIGHTS PAGE
   ============================================================ */
function updateAIPage(a) {
    // Cycle badge
    setText('aiCycleBadge', 'Cycle ' + (a.cycle || '--'));

    // Executive summary
    const es = document.getElementById('execSummary');
    if (a.executive_summary) {
        es.innerHTML = `<div class="ai-section">
            <div class="ai-section-title"><i class="fas fa-clipboard-check"></i> Assessment</div>
            <div class="ai-section-body">${esc(a.executive_summary)}</div>
        </div>`;
    }

    // AI detailed insights — parse and structure
    const insightsEl = document.getElementById('aiDetailedInsights');
    if (a.ai_insights) {
        insightsEl.innerHTML = formatAIInsights(a.ai_insights);
    } else {
        insightsEl.innerHTML = '<div class="empty-state">No AI insights available</div>';
    }

    // Recommendations
    const recsEl = document.getElementById('fullRecommendations');
    const recs = a.recommendations || [];
    if (!recs.length) {
        recsEl.innerHTML = '<div class="empty-state">No recommendations</div>';
    } else {
        recsEl.innerHTML = recs.map(r => {
            const pri = (r.priority || 'medium').toLowerCase();
            return `<div class="rec-card">
                <span class="severity-tag ${pri}">${r.priority || 'MEDIUM'}</span>
                <div class="rec-body">
                    <div class="rec-title">${esc(r.type || 'Recommendation')}</div>
                    <div class="rec-action">${esc(r.action || '')}</div>
                </div>
            </div>`;
        }).join('');
    }

    // Analysis performance chart
    updateAnalysisCharts();
}

/**
 * Parse AI raw text into structured sections.
 * Handles markdown-like headers (##, **bold**, bullet points).
 */
function formatAIInsights(text) {
    if (!text) return '<div class="empty-state">No insights</div>';

    // Split by lines
    const lines = text.split('\n');
    let html = '';
    let currentSection = null;
    let listBuffer = [];

    function flushList() {
        if (listBuffer.length) {
            html += '<ul>' + listBuffer.map(l => `<li>${esc(l)}</li>`).join('') + '</ul>';
            listBuffer = [];
        }
    }

    function flushSection() {
        flushList();
        if (currentSection) html += '</div></div>';
    }

    const icons = {
        'summary': 'fa-file-lines',
        'finding': 'fa-magnifying-glass',
        'threat': 'fa-skull-crossbones',
        'risk': 'fa-gauge-high',
        'recommend': 'fa-lightbulb',
        'action': 'fa-bolt',
        'network': 'fa-network-wired',
        'encrypt': 'fa-lock',
        'device': 'fa-laptop',
        'overview': 'fa-eye',
        'security': 'fa-shield-halved',
        'anomal': 'fa-triangle-exclamation',
        'detail': 'fa-circle-info',
        'analysis': 'fa-brain',
        'assess': 'fa-clipboard-check',
        'monitor': 'fa-desktop',
        'observ': 'fa-binoculars',
        'concern': 'fa-exclamation-circle',
        'conclus': 'fa-flag-checkered',
    };

    function pickIcon(title) {
        const lower = title.toLowerCase();
        for (const [key, icon] of Object.entries(icons)) {
            if (lower.includes(key)) return icon;
        }
        return 'fa-circle-info';
    }

    for (const rawLine of lines) {
        const line = rawLine.trim();
        if (!line) continue;

        // Detect headers: ## Header, **Header**, Header:
        const headerMatch = line.match(/^#{1,3}\s*(.+)$/) ||
                           line.match(/^\*\*([^*]+)\*\*:?$/) ||
                           (line.endsWith(':') && line.length < 80 && !line.startsWith('-') && !line.startsWith('*')
                            ? [null, line.replace(/:$/, '')]
                            : null);

        if (headerMatch) {
            flushSection();
            const title = headerMatch[1].replace(/\*\*/g, '').trim();
            const icon = pickIcon(title);
            currentSection = title;
            html += `<div class="ai-section">
                <div class="ai-section-title"><i class="fas ${icon}"></i> ${esc(title)}</div>
                <div class="ai-section-body">`;
            continue;
        }

        // Bullet points
        const bulletMatch = line.match(/^[-*•]\s+(.+)$/);
        if (bulletMatch) {
            if (!currentSection) {
                flushSection();
                currentSection = 'Analysis';
                html += `<div class="ai-section">
                    <div class="ai-section-title"><i class="fas fa-brain"></i> Analysis</div>
                    <div class="ai-section-body">`;
            }
            listBuffer.push(bulletMatch[1].replace(/\*\*/g, ''));
            continue;
        }

        // Numbered items
        const numMatch = line.match(/^\d+[.)]\s+(.+)$/);
        if (numMatch) {
            if (!currentSection) {
                flushSection();
                currentSection = 'Analysis';
                html += `<div class="ai-section">
                    <div class="ai-section-title"><i class="fas fa-brain"></i> Analysis</div>
                    <div class="ai-section-body">`;
            }
            listBuffer.push(numMatch[1].replace(/\*\*/g, ''));
            continue;
        }

        // Regular text
        flushList();
        if (!currentSection) {
            currentSection = 'Overview';
            html += `<div class="ai-section">
                <div class="ai-section-title"><i class="fas fa-eye"></i> Overview</div>
                <div class="ai-section-body">`;
        }
        html += `<p style="margin-bottom:6px">${esc(line.replace(/\*\*/g, ''))}</p>`;
    }

    flushSection();
    return html || '<div class="empty-state">No insights available</div>';
}

/* ============================================================
   ENCRYPTION PAGE
   ============================================================ */
function updateEncryptionPage(networks, findings) {
    const encData = buildEncryptionData(networks);
    const total = networks.length || 1;

    // Metric cards
    const secure = (encData['WPA2'] || 0) + (encData['WPA3'] || 0) + (encData['WPA2-EAP'] || 0);
    const weak = (encData['WPA'] || 0) + (encData['WEP'] || 0);
    const open = (encData['Open'] || 0) + (encData['OPN'] || 0);

    setText('encSecure', secure);
    setText('encWeak', weak);
    setText('encOpen', open);

    // Security score: 100 if all secure, 0 if all open
    const score = Math.round(((secure * 1.0 + weak * 0.3) / total) * 100);
    const scoreEl = document.getElementById('encScore');
    scoreEl.textContent = score + '%';
    scoreEl.className = 'metric-value ' + (score >= 70 ? 'color-green' : score >= 40 ? 'color-yellow' : 'color-red');

    setText('encryptionSummaryText',
        `${secure} secure, ${weak} weak, ${open} open out of ${total} networks`);

    // Doughnut chart
    updateDoughnutChart('encryptionDetailChart', encData);

    // Bar chart: encryption by network name
    updateEncryptionBarChart(networks);

    // Weak networks table
    const weakNets = networks.filter(n => {
        const enc = (n.encryption || n.privacy || '').toUpperCase();
        return enc.includes('WEP') || enc.includes('OPN') || enc === 'OPEN' || enc === '' ||
               (enc.includes('WPA') && !enc.includes('WPA2') && !enc.includes('WPA3'));
    });

    const wtb = document.getElementById('weakNetworksTableBody');
    if (!weakNets.length) {
        wtb.innerHTML = '<tr><td colspan="6" class="empty-state">No vulnerable networks detected — environment is secure</td></tr>';
    } else {
        wtb.innerHTML = weakNets.map(n => {
            const enc = n.encryption || n.privacy || 'Unknown';
            const vuln = getVulnerability(enc);
            const risk = getRiskLevel(enc);
            const rec = getEncRecommendation(enc);
            return `<tr>
                <td><strong>${esc(n.ssid || n.essid || 'Hidden')}</strong></td>
                <td><code style="font-size:.72rem;color:var(--text-muted)">${esc(n.bssid || '')}</code></td>
                <td><span class="enc-badge ${encBadgeClass(enc)}">${esc(enc)}</span></td>
                <td>${esc(vuln)}</td>
                <td><span class="severity-tag ${risk.toLowerCase()}">${risk}</span></td>
                <td style="font-size:.76rem">${esc(rec)}</td>
            </tr>`;
        }).join('');
    }

    // Encryption insights
    const insights = generateEncryptionInsights(encData, total, weakNets, networks);
    document.getElementById('encryptionInsights').innerHTML = insights;
}

function getVulnerability(enc) {
    const e = (enc || '').toUpperCase();
    if (e.includes('OPN') || e === 'OPEN' || e === '') return 'No encryption — all traffic visible to attackers';
    if (e.includes('WEP')) return 'WEP crackable in minutes with aircrack-ng';
    if (e.includes('WPA') && !e.includes('WPA2') && !e.includes('WPA3')) return 'WPA-TKIP vulnerable to TKIP attacks';
    return 'Potential misconfiguration';
}

function getRiskLevel(enc) {
    const e = (enc || '').toUpperCase();
    if (e.includes('OPN') || e === 'OPEN' || e === '') return 'CRITICAL';
    if (e.includes('WEP')) return 'HIGH';
    return 'MEDIUM';
}

function getEncRecommendation(enc) {
    const e = (enc || '').toUpperCase();
    if (e.includes('OPN') || e === 'OPEN' || e === '') return 'Enable WPA2-AES or WPA3 immediately';
    if (e.includes('WEP')) return 'Upgrade to WPA2-AES or WPA3. WEP is deprecated.';
    if (e.includes('WPA') && !e.includes('WPA2')) return 'Upgrade to WPA2-AES. WPA-TKIP is deprecated.';
    return 'Review encryption configuration';
}

function generateEncryptionInsights(encData, total, weakNets, networks) {
    let html = '';

    // Overall encryption health
    const securePct = Math.round(((encData['WPA2'] || 0) + (encData['WPA3'] || 0) + (encData['WPA2-EAP'] || 0)) / total * 100);
    if (securePct >= 80) {
        html += insightCard('good', 'fa-check-circle', 'Strong Encryption Coverage',
            `${securePct}% of discovered networks use WPA2 or WPA3 encryption. Your wireless environment has strong encryption standards.`);
    } else if (securePct >= 50) {
        html += insightCard('warning', 'fa-exclamation-triangle', 'Mixed Encryption Environment',
            `Only ${securePct}% of networks use strong encryption (WPA2/WPA3). ${100 - securePct}% of networks may be vulnerable to interception or attack.`);
    } else {
        html += insightCard('danger', 'fa-shield-virus', 'Weak Encryption Environment',
            `Only ${securePct}% of networks use strong encryption. This environment is at significant risk. Immediate remediation is recommended.`);
    }

    // Open networks
    const openCount = (encData['Open'] || 0) + (encData['OPN'] || 0);
    if (openCount > 0) {
        html += insightCard('danger', 'fa-unlock', `${openCount} Open Network${openCount > 1 ? 's' : ''} Detected`,
            'Open networks transmit all data in cleartext. Attackers can capture credentials, session tokens, and sensitive data using passive sniffing tools. These networks should be immediately secured with WPA2-AES or WPA3.');
    }

    // WEP networks
    const wepCount = encData['WEP'] || 0;
    if (wepCount > 0) {
        html += insightCard('danger', 'fa-bug', `${wepCount} WEP-Encrypted Network${wepCount > 1 ? 's' : ''}`,
            'WEP (Wired Equivalent Privacy) can be cracked in under 5 minutes using tools like aircrack-ng. WEP keys can be recovered from captured IV packets. All WEP networks should be upgraded to WPA2-AES immediately.');
    }

    // WPA (not WPA2) networks
    const wpaCount = encData['WPA'] || 0;
    if (wpaCount > 0) {
        html += insightCard('warning', 'fa-triangle-exclamation', `${wpaCount} WPA-TKIP Network${wpaCount > 1 ? 's' : ''}`,
            'WPA with TKIP is deprecated and vulnerable to Beck-Tews and Ohigashi-Morii attacks. While more secure than WEP, it should be upgraded to WPA2-AES (CCMP) or WPA3-SAE for robust protection.');
    }

    // WPA3 networks
    const wpa3Count = encData['WPA3'] || 0;
    if (wpa3Count > 0) {
        html += insightCard('good', 'fa-shield-halved', `${wpa3Count} WPA3 Network${wpa3Count > 1 ? 's' : ''} (Best Practice)`,
            'WPA3 uses Simultaneous Authentication of Equals (SAE) which provides forward secrecy and resistance to offline dictionary attacks. This is the current gold standard for WiFi security.');
    }

    // WPA2 analysis
    const wpa2Count = (encData['WPA2'] || 0) + (encData['WPA2-EAP'] || 0);
    if (wpa2Count > 0) {
        html += insightCard('good', 'fa-lock', `${wpa2Count} WPA2 Network${wpa2Count > 1 ? 's' : ''}`,
            'WPA2-AES (CCMP) provides strong encryption. Ensure strong passwords (12+ characters) are used to prevent brute-force attacks. Consider upgrading to WPA3 where client devices support it.');
    }

    // If no networks at all
    if (total <= 1 && networks.length === 0) {
        html += insightCard('warning', 'fa-satellite-dish', 'Limited Network Data',
            'Very few networks have been discovered. The wireless adapter may need to be in monitor mode, or Kismet/Aircrack-ng may still be initializing. Wait for more collection cycles.');
    }

    return html || '<div class="empty-state">Gathering encryption data...</div>';
}

function insightCard(type, icon, title, desc) {
    return `<div class="enc-insight ${type}">
        <div class="enc-insight-icon"><i class="fas ${icon}"></i></div>
        <div class="enc-insight-body">
            <div class="enc-insight-title">${esc(title)}</div>
            <div class="enc-insight-desc">${esc(desc)}</div>
        </div>
    </div>`;
}

/* ============================================================
   CHARTS
   ============================================================ */
const chartColors = {
    'WPA3': '#10b981', 'WPA2': '#3b82f6', 'WPA2-EAP': '#818cf8',
    'WPA': '#eab308', 'WEP': '#ef4444', 'Open': '#dc2626', 'OPN': '#dc2626',
    'Unknown': '#64748b',
};

function initCharts() {
    // All charts created lazily on first data
}

function getOrCreateChart(canvasId, config) {
    if (charts[canvasId]) return charts[canvasId];
    const ctx = document.getElementById(canvasId);
    if (!ctx) return null;
    charts[canvasId] = new Chart(ctx, config);
    return charts[canvasId];
}

function updateDoughnutChart(canvasId, encData) {
    const labels = Object.keys(encData);
    const values = Object.values(encData);
    const colors = labels.map(l => chartColors[l] || '#64748b');

    const chart = getOrCreateChart(canvasId, {
        type: 'doughnut',
        data: { labels, datasets: [{ data: values, backgroundColor: colors, borderColor: '#151d2b', borderWidth: 2 }] },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: { position: 'right', labels: { color: '#94a3b8', font: { size: 11 }, padding: 10, usePointStyle: true } },
                tooltip: { backgroundColor: '#1a2437', titleColor: '#e4eaf3', bodyColor: '#94a3b8', borderColor: '#253347', borderWidth: 1 },
            },
            cutout: '62%',
        }
    });

    if (chart) {
        chart.data.labels = labels;
        chart.data.datasets[0].data = values;
        chart.data.datasets[0].backgroundColor = colors;
        chart.update('none');
    }
}

function updateRiskHistoryChart() {
    const labels = riskHistory.map(h => '#' + h.cycle);
    const riskData = riskHistory.map(h => h.risk);
    const findingsData = riskHistory.map(h => h.findings);

    const chart = getOrCreateChart('riskHistoryChart', {
        type: 'line',
        data: {
            labels,
            datasets: [
                {
                    label: 'Risk Level',
                    data: riskData,
                    borderColor: '#f97316',
                    backgroundColor: 'rgba(249,115,22,.1)',
                    tension: .3,
                    fill: true,
                    yAxisID: 'y',
                },
                {
                    label: 'Findings',
                    data: findingsData,
                    borderColor: '#3b82f6',
                    backgroundColor: 'rgba(59,130,246,.1)',
                    tension: .3,
                    fill: false,
                    yAxisID: 'y1',
                }
            ]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            interaction: { mode: 'index', intersect: false },
            scales: {
                x: { ticks: { color: '#5a6a80', font: { size: 10 } }, grid: { color: 'rgba(255,255,255,.03)' } },
                y: {
                    position: 'left',
                    min: 0, max: 4,
                    ticks: { color: '#f97316', callback: v => ['LOW','','MEDIUM','HIGH','CRITICAL'][v] || '', stepSize: 1 },
                    grid: { color: 'rgba(255,255,255,.03)' },
                },
                y1: {
                    position: 'right',
                    ticks: { color: '#3b82f6' },
                    grid: { drawOnChartArea: false },
                },
            },
            plugins: {
                legend: { labels: { color: '#94a3b8', font: { size: 10 }, usePointStyle: true } },
                tooltip: { backgroundColor: '#1a2437', titleColor: '#e4eaf3', bodyColor: '#94a3b8' },
            }
        }
    });

    if (chart) {
        chart.data.labels = labels;
        chart.data.datasets[0].data = riskData;
        chart.data.datasets[1].data = findingsData;
        chart.update('none');
    }
}

function updateSignalChart(networks) {
    const sorted = [...networks]
        .filter(n => n.signal || n.power)
        .sort((a, b) => (parseInt(b.signal || b.power) || -100) - (parseInt(a.signal || a.power) || -100))
        .slice(0, 15);

    const labels = sorted.map(n => (n.ssid || n.essid || 'Hidden').substring(0, 15));
    const data = sorted.map(n => parseInt(n.signal || n.power) || -100);
    const colors = data.map(d => d > -50 ? '#10b981' : d > -70 ? '#eab308' : '#ef4444');

    const chart = getOrCreateChart('signalChart', {
        type: 'bar',
        data: {
            labels,
            datasets: [{ label: 'Signal (dBm)', data, backgroundColor: colors, borderRadius: 4 }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            indexAxis: 'y',
            scales: {
                x: { ticks: { color: '#5a6a80' }, grid: { color: 'rgba(255,255,255,.03)' } },
                y: { ticks: { color: '#94a3b8', font: { size: 10 } }, grid: { display: false } },
            },
            plugins: {
                legend: { display: false },
                tooltip: { backgroundColor: '#1a2437', titleColor: '#e4eaf3', bodyColor: '#94a3b8' },
            }
        }
    });

    if (chart) {
        chart.data.labels = labels;
        chart.data.datasets[0].data = data;
        chart.data.datasets[0].backgroundColor = colors;
        chart.update('none');
    }
}

function updateFindingsSeverityChart(counts) {
    const labels = ['Critical', 'High', 'Medium', 'Low'];
    const data = [counts.CRITICAL, counts.HIGH, counts.MEDIUM, counts.LOW];
    const colors = ['#ef4444', '#f97316', '#eab308', '#3b82f6'];

    const chart = getOrCreateChart('findingsSeverityChart', {
        type: 'bar',
        data: {
            labels,
            datasets: [{ label: 'Count', data, backgroundColor: colors, borderRadius: 6 }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            scales: {
                x: { ticks: { color: '#94a3b8' }, grid: { display: false } },
                y: { beginAtZero: true, ticks: { color: '#5a6a80', stepSize: 1 }, grid: { color: 'rgba(255,255,255,.03)' } },
            },
            plugins: {
                legend: { display: false },
                tooltip: { backgroundColor: '#1a2437', titleColor: '#e4eaf3', bodyColor: '#94a3b8' },
            }
        }
    });

    if (chart) {
        chart.data.datasets[0].data = data;
        chart.update('none');
    }
}

function updateEncryptionBarChart(networks) {
    const sorted = [...networks].slice(0, 20);
    const labels = sorted.map(n => (n.ssid || n.essid || 'Hidden').substring(0, 12));
    const data = sorted.map(() => 1);
    const colors = sorted.map(n => {
        const enc = (n.encryption || n.privacy || '').toUpperCase();
        if (enc.includes('WPA3')) return '#10b981';
        if (enc.includes('WPA2')) return '#3b82f6';
        if (enc.includes('WPA')) return '#eab308';
        if (enc.includes('WEP')) return '#ef4444';
        if (enc.includes('OPN') || enc === 'OPEN' || enc === '') return '#dc2626';
        return '#64748b';
    });

    const chart = getOrCreateChart('encryptionBarChart', {
        type: 'bar',
        data: {
            labels,
            datasets: [{ label: 'Encryption', data, backgroundColor: colors, borderRadius: 4 }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            indexAxis: 'y',
            scales: {
                x: { display: false },
                y: { ticks: { color: '#94a3b8', font: { size: 10 } }, grid: { display: false } },
            },
            plugins: {
                legend: { display: false },
                tooltip: {
                    backgroundColor: '#1a2437',
                    callbacks: {
                        label: (ctx) => {
                            const n = sorted[ctx.dataIndex];
                            return n.encryption || n.privacy || 'Unknown';
                        }
                    }
                },
            }
        }
    });

    if (chart) {
        chart.data.labels = labels;
        chart.data.datasets[0].data = data;
        chart.data.datasets[0].backgroundColor = colors;
        chart.update('none');
    }
}

function updateAnalysisCharts() {
    // Analysis time chart
    const labels = riskHistory.map(h => '#' + h.cycle);
    const durations = riskHistory.map(h => h.duration);

    const tChart = getOrCreateChart('analysisTimeChart', {
        type: 'line',
        data: {
            labels,
            datasets: [{
                label: 'Duration (s)',
                data: durations,
                borderColor: '#06b6d4',
                backgroundColor: 'rgba(6,182,212,.1)',
                fill: true,
                tension: .3,
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            scales: {
                x: { ticks: { color: '#5a6a80' }, grid: { color: 'rgba(255,255,255,.03)' } },
                y: { beginAtZero: true, ticks: { color: '#5a6a80' }, grid: { color: 'rgba(255,255,255,.03)' } },
            },
            plugins: {
                legend: { labels: { color: '#94a3b8', font: { size: 10 } } },
                tooltip: { backgroundColor: '#1a2437' },
            }
        }
    });

    if (tChart) {
        tChart.data.labels = labels;
        tChart.data.datasets[0].data = durations;
        tChart.update('none');
    }

    // Findings trend chart
    const findingsData = riskHistory.map(h => h.findings);
    const fChart = getOrCreateChart('findingsTrendChart', {
        type: 'line',
        data: {
            labels,
            datasets: [{
                label: 'Findings',
                data: findingsData,
                borderColor: '#a855f7',
                backgroundColor: 'rgba(168,85,247,.1)',
                fill: true,
                tension: .3,
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            scales: {
                x: { ticks: { color: '#5a6a80' }, grid: { color: 'rgba(255,255,255,.03)' } },
                y: { beginAtZero: true, ticks: { color: '#5a6a80' }, grid: { color: 'rgba(255,255,255,.03)' } },
            },
            plugins: {
                legend: { labels: { color: '#94a3b8', font: { size: 10 } } },
                tooltip: { backgroundColor: '#1a2437' },
            }
        }
    });

    if (fChart) {
        fChart.data.labels = labels;
        fChart.data.datasets[0].data = findingsData;
        fChart.update('none');
    }
}

/* ============================================================
   RENDER HELPERS
   ============================================================ */
function renderAlertCard(alert) {
    const sev = (alert.severity || 'info').toLowerCase();
    const time = alert.timestamp ? new Date(alert.timestamp).toLocaleTimeString() : '--:--';
    return `<div class="alert-card sev-${sev}">
        <div class="alert-top">
            <div class="alert-top-left">
                <span class="severity-tag ${sev}">${alert.severity || 'INFO'}</span>
                <span class="alert-type">${esc(alert.type || 'Unknown')}</span>
            </div>
            <span class="alert-time">${time}</span>
        </div>
        <div class="alert-desc">${esc(alert.description || '')}</div>
        ${alert.recommendation ? `<div class="alert-rec"><i class="fas fa-lightbulb"></i> ${esc(alert.recommendation)}</div>` : ''}
        <button class="ack-btn" onclick="ackAlert('${alert.id}')"><i class="fas fa-check"></i> Acknowledge</button>
    </div>`;
}

function renderRecentAlerts(alerts) {
    const el = document.getElementById('recentAlerts');
    if (!alerts.length) { el.innerHTML = '<div class="empty-state">No alerts — all clear</div>'; return; }
    el.innerHTML = alerts.map(renderAlertCard).join('');
}

function renderTopRecs(recs) {
    const el = document.getElementById('topRecommendations');
    if (!recs.length) { el.innerHTML = '<div class="empty-state">No recommendations yet</div>'; return; }
    el.innerHTML = recs.slice(0, 5).map(r => {
        const pri = (r.priority || 'medium').toLowerCase();
        return `<div class="rec-card">
            <span class="severity-tag ${pri}">${r.priority || 'MEDIUM'}</span>
            <div class="rec-body">
                <div class="rec-title">${esc(r.type || '')}</div>
                <div class="rec-action">${esc(r.action || '')}</div>
            </div>
        </div>`;
    }).join('');
}

/* ============================================================
   DATA EXTRACTION HELPERS
   ============================================================ */
function extractNetworks(a) {
    const nets = [];
    const seen = new Set();
    const raw = a.raw_indicators || {};

    // From aircrack networks
    const landscape = a._landscape || {};
    const airNets = landscape.aircrack_networks || [];
    for (const n of airNets) {
        const key = n.bssid || n.essid;
        if (key && !seen.has(key)) { seen.add(key); nets.push(normalizeNetwork(n, 'aircrack')); }
    }

    // From findings — extract networks mentioned
    for (const f of (a.findings || [])) {
        if (f.bssid && !seen.has(f.bssid)) {
            seen.add(f.bssid);
            nets.push({
                ssid: f.ssid || f.network || 'Unknown',
                bssid: f.bssid || '',
                channel: f.channel || '',
                encryption: f.encryption || '',
                signal: f.signal || '',
                is_known: f.is_known || false,
                source: 'finding',
            });
        }
    }

    return nets;
}

function extractClients(a) {
    const landscape = a._landscape || {};
    return landscape.client_associations || [];
}

function normalizeNetwork(n, source) {
    return {
        ssid: n.essid || n.ssid || n.name || 'Hidden',
        bssid: n.bssid || n.macaddr || '',
        channel: n.channel || '',
        encryption: n.privacy || n.encryption || n.crypt || 'Unknown',
        signal: n.power || n.signal || '',
        clients: n.clients || '',
        is_known: n.is_known || false,
        source,
    };
}

function buildEncryptionData(networks) {
    const counts = {};
    for (const n of networks) {
        const enc = normalizeEncryption(n.encryption || n.privacy || '');
        counts[enc] = (counts[enc] || 0) + 1;
    }
    // Ensure at least some data for demo
    if (Object.keys(counts).length === 0) counts['Unknown'] = 0;
    return counts;
}

function normalizeEncryption(enc) {
    const e = (enc || '').toUpperCase();
    if (e.includes('WPA3')) return 'WPA3';
    if (e.includes('WPA2') && e.includes('EAP')) return 'WPA2-EAP';
    if (e.includes('WPA2')) return 'WPA2';
    if (e.includes('WPA') && !e.includes('WPA2') && !e.includes('WPA3')) return 'WPA';
    if (e.includes('WEP')) return 'WEP';
    if (e.includes('OPN') || e === 'OPEN' || e === '') return 'Open';
    if (e === 'UNKNOWN' || e === '') return 'Unknown';
    return enc || 'Unknown';
}

function encBadgeClass(enc) {
    const e = (enc || '').toUpperCase();
    if (e.includes('WPA3')) return 'enc-wpa3';
    if (e.includes('WPA2')) return 'enc-wpa2';
    if (e.includes('WPA')) return 'enc-wpa';
    if (e.includes('WEP')) return 'enc-wep';
    if (e.includes('OPN') || e === 'OPEN') return 'enc-open';
    return 'enc-unknown';
}

function riskToNum(r) {
    return { LOW: 0, NOMINAL: 0, MEDIUM: 2, HIGH: 3, CRITICAL: 4 }[r?.toUpperCase()] ?? 1;
}

function severitySummary(findings) {
    const c = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
    findings.forEach(f => { const s = (f.severity || '').toUpperCase(); if (c[s] !== undefined) c[s]++; });
    const parts = [];
    if (c.CRITICAL) parts.push(c.CRITICAL + ' critical');
    if (c.HIGH) parts.push(c.HIGH + ' high');
    if (c.MEDIUM) parts.push(c.MEDIUM + ' medium');
    if (c.LOW) parts.push(c.LOW + ' low');
    return parts.join(', ') || 'None';
}

function severitySummaryAlerts(alerts) {
    const c = { CRITICAL: 0, HIGH: 0 };
    alerts.forEach(a => { const s = (a.severity || '').toUpperCase(); if (c[s] !== undefined) c[s]++; });
    const parts = [];
    if (c.CRITICAL) parts.push(c.CRITICAL + ' critical');
    if (c.HIGH) parts.push(c.HIGH + ' high');
    return parts.join(', ') || `${alerts.length} active`;
}

function setText(id, val) {
    const el = document.getElementById(id);
    if (el) el.textContent = val;
}

function esc(text) {
    if (!text) return '';
    const el = document.createElement('div');
    el.textContent = String(text);
    return el.innerHTML;
}

async function ackAlert(id) {
    await fetch(`/api/alerts/${id}/acknowledge`, { method: 'POST' });
    fetchAPI('/api/alerts').then(r => { if (r?.alerts) updateAlerts(r.alerts); });
}

// Request notification permission
if ('Notification' in window && Notification.permission === 'default') {
    Notification.requestPermission();
}

/* ============================================================
   ANALYTICS PAGE (Historical / Overall Analysis – SQLite backed)
   ============================================================ */
let histCharts = {};

function histGetOrCreate(canvasId, config) {
    if (histCharts[canvasId]) return histCharts[canvasId];
    const ctx = document.getElementById(canvasId);
    if (!ctx) return null;
    histCharts[canvasId] = new Chart(ctx, config);
    return histCharts[canvasId];
}

async function fetchAnalyticsData() {
    const [stats, cycles, severity, encryption, devices, topDevices, sessions, histAlerts, riskTL, findTypes, dbInfo] = await Promise.all([
        fetchAPI('/api/history/stats'),
        fetchAPI('/api/history/cycles'),
        fetchAPI('/api/history/severity'),
        fetchAPI('/api/history/encryption'),
        fetchAPI('/api/history/devices'),
        fetchAPI('/api/history/top-devices'),
        fetchAPI('/api/history/sessions'),
        fetchAPI('/api/history/alerts'),
        fetchAPI('/api/history/risk-timeline'),
        fetchAPI('/api/history/finding-types'),
        fetchAPI('/api/history/db-info'),
    ]);

    if (stats?.stats) renderHistStats(stats.stats);
    if (riskTL?.timeline) renderHistRiskTimeline(riskTL.timeline);
    if (severity?.severity) renderHistSeverityTime(severity.severity);
    if (devices?.devices) renderHistDevicesTime(devices.devices);
    if (encryption?.encryption) renderHistEncryptionTime(encryption.encryption);
    if (topDevices?.top_devices) renderHistTopDevices(topDevices.top_devices);
    if (sessions?.sessions) renderHistSessions(sessions.sessions);
    if (histAlerts?.alerts) renderHistAlerts(histAlerts.alerts);
    if (findTypes?.finding_types) renderHistFindingTypes(findTypes.finding_types);
    if (dbInfo?.db) renderDBInfo(dbInfo.db, stats?.stats);
}

/* ----- Stat cards ----- */
function renderHistStats(s) {
    setText('histCycles', s.total_cycles || 0);
    setText('histCyclesDetail', s.first_seen ? `Since ${fmtDate(s.first_seen)}` : 'No data yet');
    setText('histFindings', s.total_findings || 0);
    setText('histFindingsDetail', `avg ${s.avg_findings_per_cycle || 0}/cycle, max ${s.max_findings_in_cycle || 0}`);
    setText('histAlerts', s.total_alerts || 0);
    setText('histAlertsDetail', `avg anomalies ${s.avg_anomalies_per_cycle || 0}/cycle`);
    setText('histUniqueAPs', s.unique_aps || 0);
    setText('histUniqueClients', `${s.unique_clients || 0} clients`);
    setText('histAvgDuration', (s.avg_duration || 0) + 's');
    setText('histLLMUsage', `${s.llm_usage_pct || 0}% LLM`);
    setText('analyticsSummary',
        `${s.total_cycles} cycles | ${s.total_findings} findings | ${s.unique_aps} APs discovered | data since ${fmtDate(s.first_seen)}`);

    // Risk distribution doughnut
    const rd = s.risk_distribution || {};
    const riskLabels = Object.keys(rd);
    const riskValues = Object.values(rd);
    const riskColors = riskLabels.map(l => ({'CRITICAL':'#ef4444','HIGH':'#f97316','MEDIUM':'#eab308','LOW':'#3b82f6','UNKNOWN':'#64748b','NOMINAL':'#10b981'}[l] || '#64748b'));
    const rc = histGetOrCreate('histRiskDistChart', {
        type: 'doughnut',
        data: { labels: riskLabels, datasets: [{ data: riskValues, backgroundColor: riskColors, borderColor: '#151d2b', borderWidth: 2 }] },
        options: { responsive: true, maintainAspectRatio: false, cutout: '58%',
            plugins: { legend: { position: 'right', labels: { color: '#94a3b8', font: { size: 11 }, padding: 10, usePointStyle: true } },
                       tooltip: { backgroundColor: '#1a2437', titleColor: '#e4eaf3', bodyColor: '#94a3b8' } } }
    });
    if (rc) { rc.data.labels = riskLabels; rc.data.datasets[0].data = riskValues; rc.data.datasets[0].backgroundColor = riskColors; rc.update('none'); }

    // Severity distribution doughnut
    const sd = s.severity_distribution || {};
    const sevLabels = Object.keys(sd);
    const sevValues = Object.values(sd);
    const sevColors = sevLabels.map(l => ({'CRITICAL':'#ef4444','HIGH':'#f97316','MEDIUM':'#eab308','LOW':'#3b82f6','INFO':'#10b981'}[l] || '#64748b'));
    const sc = histGetOrCreate('histSevDistChart', {
        type: 'doughnut',
        data: { labels: sevLabels, datasets: [{ data: sevValues, backgroundColor: sevColors, borderColor: '#151d2b', borderWidth: 2 }] },
        options: { responsive: true, maintainAspectRatio: false, cutout: '58%',
            plugins: { legend: { position: 'right', labels: { color: '#94a3b8', font: { size: 11 }, padding: 10, usePointStyle: true } },
                       tooltip: { backgroundColor: '#1a2437', titleColor: '#e4eaf3', bodyColor: '#94a3b8' } } }
    });
    if (sc) { sc.data.labels = sevLabels; sc.data.datasets[0].data = sevValues; sc.data.datasets[0].backgroundColor = sevColors; sc.update('none'); }
}

/* ----- Risk timeline chart ----- */
function renderHistRiskTimeline(tl) {
    const labels = tl.map(d => '#' + d.cycle_num);
    const riskData = tl.map(d => riskToNum(d.risk_level));
    const findData = tl.map(d => d.findings_count);
    const anomData = tl.map(d => d.anomalies_count);

    const c = histGetOrCreate('histRiskTimelineChart', {
        type: 'line',
        data: {
            labels,
            datasets: [
                { label: 'Risk Level', data: riskData, borderColor: '#f97316', backgroundColor: 'rgba(249,115,22,.08)', tension: .3, fill: true, yAxisID: 'y' },
                { label: 'Findings', data: findData, borderColor: '#3b82f6', backgroundColor: 'rgba(59,130,246,.05)', tension: .3, fill: false, yAxisID: 'y1' },
                { label: 'Anomalies', data: anomData, borderColor: '#a855f7', backgroundColor: 'rgba(168,85,247,.05)', tension: .3, fill: false, yAxisID: 'y1', borderDash: [5,3] },
            ]
        },
        options: {
            responsive: true, maintainAspectRatio: false,
            interaction: { mode: 'index', intersect: false },
            scales: {
                x: { ticks: { color: '#5a6a80', font: { size: 9 }, maxTicksLimit: 30 }, grid: { color: 'rgba(255,255,255,.03)' } },
                y: { position: 'left', min: 0, max: 4,
                     ticks: { color: '#f97316', callback: v => ['LOW','','MEDIUM','HIGH','CRITICAL'][v] || '', stepSize: 1 },
                     grid: { color: 'rgba(255,255,255,.03)' } },
                y1: { position: 'right', ticks: { color: '#3b82f6' }, grid: { drawOnChartArea: false } },
            },
            plugins: {
                legend: { labels: { color: '#94a3b8', font: { size: 10 }, usePointStyle: true } },
                tooltip: { backgroundColor: '#1a2437', titleColor: '#e4eaf3', bodyColor: '#94a3b8' },
            }
        }
    });
    if (c) {
        c.data.labels = labels;
        c.data.datasets[0].data = riskData;
        c.data.datasets[1].data = findData;
        c.data.datasets[2].data = anomData;
        c.update('none');
    }
}

/* ----- Severity over time (stacked bar) ----- */
function renderHistSeverityTime(data) {
    const labels = data.map(d => '#' + d.cycle);
    const c = histGetOrCreate('histSevTimeChart', {
        type: 'bar',
        data: {
            labels,
            datasets: [
                { label: 'Critical', data: data.map(d => d.CRITICAL), backgroundColor: '#ef4444', stack: 's1' },
                { label: 'High', data: data.map(d => d.HIGH), backgroundColor: '#f97316', stack: 's1' },
                { label: 'Medium', data: data.map(d => d.MEDIUM), backgroundColor: '#eab308', stack: 's1' },
                { label: 'Low', data: data.map(d => d.LOW), backgroundColor: '#3b82f6', stack: 's1' },
            ]
        },
        options: {
            responsive: true, maintainAspectRatio: false,
            scales: {
                x: { stacked: true, ticks: { color: '#5a6a80', font: { size: 9 }, maxTicksLimit: 25 }, grid: { display: false } },
                y: { stacked: true, beginAtZero: true, ticks: { color: '#5a6a80' }, grid: { color: 'rgba(255,255,255,.03)' } },
            },
            plugins: {
                legend: { labels: { color: '#94a3b8', font: { size: 10 }, usePointStyle: true } },
                tooltip: { backgroundColor: '#1a2437', titleColor: '#e4eaf3', bodyColor: '#94a3b8' },
            }
        }
    });
    if (c) {
        c.data.labels = labels;
        c.data.datasets[0].data = data.map(d => d.CRITICAL);
        c.data.datasets[1].data = data.map(d => d.HIGH);
        c.data.datasets[2].data = data.map(d => d.MEDIUM);
        c.data.datasets[3].data = data.map(d => d.LOW);
        c.update('none');
    }
}

/* ----- Devices over time ----- */
function renderHistDevicesTime(data) {
    const labels = data.map(d => '#' + d.cycle);
    const c = histGetOrCreate('histDevicesTimeChart', {
        type: 'line',
        data: {
            labels,
            datasets: [
                { label: 'Access Points', data: data.map(d => d.aps), borderColor: '#10b981', backgroundColor: 'rgba(16,185,129,.1)', tension: .3, fill: true },
                { label: 'Clients', data: data.map(d => d.clients), borderColor: '#06b6d4', backgroundColor: 'rgba(6,182,212,.1)', tension: .3, fill: true },
            ]
        },
        options: {
            responsive: true, maintainAspectRatio: false,
            interaction: { mode: 'index', intersect: false },
            scales: {
                x: { ticks: { color: '#5a6a80', font: { size: 9 }, maxTicksLimit: 25 }, grid: { color: 'rgba(255,255,255,.03)' } },
                y: { beginAtZero: true, ticks: { color: '#5a6a80' }, grid: { color: 'rgba(255,255,255,.03)' } },
            },
            plugins: {
                legend: { labels: { color: '#94a3b8', font: { size: 10 }, usePointStyle: true } },
                tooltip: { backgroundColor: '#1a2437', titleColor: '#e4eaf3', bodyColor: '#94a3b8' },
            }
        }
    });
    if (c) {
        c.data.labels = labels;
        c.data.datasets[0].data = data.map(d => d.aps);
        c.data.datasets[1].data = data.map(d => d.clients);
        c.update('none');
    }
}

/* ----- Encryption protocols over time (stacked area) ----- */
function renderHistEncryptionTime(data) {
    if (!data.length) return;
    const allProtos = new Set();
    data.forEach(d => Object.keys(d).filter(k => k !== 'cycle').forEach(k => allProtos.add(k)));
    const protos = [...allProtos];
    const labels = data.map(d => '#' + d.cycle);

    const encColors = { 'WPA3': '#10b981', 'WPA2': '#3b82f6', 'WPA2-EAP': '#818cf8', 'WPA': '#eab308', 'WEP': '#ef4444', 'Open': '#dc2626', 'OPN': '#dc2626', 'Unknown': '#64748b' };
    const datasets = protos.map(p => ({
        label: p,
        data: data.map(d => d[p] || 0),
        borderColor: encColors[p] || '#64748b',
        backgroundColor: (encColors[p] || '#64748b') + '20',
        fill: true,
        tension: .3,
        stack: 'enc',
    }));

    const c = histGetOrCreate('histEncTimeChart', {
        type: 'line',
        data: { labels, datasets },
        options: {
            responsive: true, maintainAspectRatio: false,
            interaction: { mode: 'index', intersect: false },
            scales: {
                x: { ticks: { color: '#5a6a80', font: { size: 9 }, maxTicksLimit: 25 }, grid: { color: 'rgba(255,255,255,.03)' } },
                y: { stacked: true, beginAtZero: true, ticks: { color: '#5a6a80' }, grid: { color: 'rgba(255,255,255,.03)' } },
            },
            plugins: {
                legend: { labels: { color: '#94a3b8', font: { size: 10 }, usePointStyle: true } },
                tooltip: { backgroundColor: '#1a2437', titleColor: '#e4eaf3', bodyColor: '#94a3b8' },
            }
        }
    });
    if (c) {
        c.data.labels = labels;
        protos.forEach((p, i) => {
            if (c.data.datasets[i]) c.data.datasets[i].data = data.map(d => d[p] || 0);
        });
        c.update('none');
    }
}

/* ----- Top finding types (horizontal bar) ----- */
function renderHistFindingTypes(ft) {
    const types = ft.types || [];
    if (!types.length) return;
    const totals = {};
    for (const t of types) {
        totals[t] = (ft.data || []).reduce((sum, d) => sum + (d[t] || 0), 0);
    }
    const sorted = Object.entries(totals).sort((a, b) => b[1] - a[1]);
    const labels = sorted.map(e => e[0]);
    const values = sorted.map(e => e[1]);
    const colors = ['#ef4444','#f97316','#eab308','#10b981','#3b82f6','#a855f7','#06b6d4','#64748b'];

    const c = histGetOrCreate('histTopFindingsChart', {
        type: 'bar',
        data: { labels, datasets: [{ label: 'Count', data: values, backgroundColor: colors.slice(0, labels.length), borderRadius: 4 }] },
        options: {
            responsive: true, maintainAspectRatio: false, indexAxis: 'y',
            scales: {
                x: { beginAtZero: true, ticks: { color: '#5a6a80' }, grid: { color: 'rgba(255,255,255,.03)' } },
                y: { ticks: { color: '#94a3b8', font: { size: 10 } }, grid: { display: false } },
            },
            plugins: {
                legend: { display: false },
                tooltip: { backgroundColor: '#1a2437', titleColor: '#e4eaf3', bodyColor: '#94a3b8' },
            }
        }
    });
    if (c) { c.data.labels = labels; c.data.datasets[0].data = values; c.update('none'); }
}

/* ----- Top devices table ----- */
function renderHistTopDevices(devs) {
    const tb = document.getElementById('histTopDevicesBody');
    if (!devs.length) { tb.innerHTML = '<tr><td colspan="6" class="empty-state">No devices recorded</td></tr>'; return; }
    tb.innerHTML = devs.map(d => `<tr>
        <td><strong>${esc(d.ssid || 'Hidden')}</strong></td>
        <td><code style="font-size:.72rem;color:var(--text-muted)">${esc(d.mac || '')}</code></td>
        <td><span class="enc-badge ${encBadgeClass(d.encryption || '')}">${esc(d.encryption || 'Unknown')}</span></td>
        <td><strong>${d.seen_count}</strong></td>
        <td style="font-size:.72rem">${fmtDateTime(d.first_seen)}</td>
        <td style="font-size:.72rem">${fmtDateTime(d.last_seen)}</td>
    </tr>`).join('');
}

/* ----- Session history table ----- */
function renderHistSessions(sessions) {
    const tb = document.getElementById('histSessionsBody');
    if (!sessions.length) { tb.innerHTML = '<tr><td colspan="7" class="empty-state">No sessions recorded</td></tr>'; return; }
    tb.innerHTML = sessions.map(s => {
        const risk = s.dominant_risk || 'UNKNOWN';
        return `<tr>
            <td style="font-size:.74rem">${fmtDateTime(s.start)}</td>
            <td style="font-size:.74rem">${fmtDateTime(s.end)}</td>
            <td><strong>${s.cycles}</strong></td>
            <td>${s.findings}</td>
            <td>${s.anomalies}</td>
            <td>${s.alerts}</td>
            <td><span class="severity-tag ${risk.toLowerCase()}">${risk}</span></td>
        </tr>`;
    }).join('');
}

/* ----- Historical alerts ----- */
function renderHistAlerts(alerts) {
    const el = document.getElementById('histAlertsList');
    if (!alerts.length) { el.innerHTML = '<div class="empty-state">No historical alerts</div>'; return; }
    el.innerHTML = alerts.slice(0, 50).map(a => {
        const sev = (a.severity || 'info').toLowerCase();
        const time = a.timestamp ? fmtDateTime(a.timestamp) : '--';
        return `<div class="alert-card sev-${sev}">
            <div class="alert-top">
                <div class="alert-top-left">
                    <span class="severity-tag ${sev}">${a.severity || 'INFO'}</span>
                    <span class="alert-type">${esc(a.alert_type || a.type || '')}</span>
                    <span style="font-size:.68rem;color:var(--text-muted)">Cycle #${a.cycle_num || '?'}</span>
                </div>
                <span class="alert-time">${time}</span>
            </div>
            <div class="alert-desc">${esc(a.description || '')}</div>
            ${a.recommendation ? `<div class="alert-rec"><i class="fas fa-lightbulb"></i> ${esc(a.recommendation)}</div>` : ''}
        </div>`;
    }).join('');
}

/* ----- DB info ----- */
function renderDBInfo(db, stats) {
    setText('dbPath', db.path || '--');
    setText('dbSize', db.size_human || '--');
    setText('dbFirstSeen', stats?.first_seen ? fmtDateTime(stats.first_seen) : '--');
    setText('dbLastSeen', stats?.last_seen ? fmtDateTime(stats.last_seen) : '--');
}

/* ----- Date formatting helpers ----- */
function fmtDate(iso) {
    if (!iso) return '--';
    try { return new Date(iso).toLocaleDateString(); } catch { return iso; }
}
function fmtDateTime(iso) {
    if (!iso) return '--';
    try {
        const d = new Date(iso);
        return d.toLocaleDateString() + ' ' + d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    } catch { return iso; }
}

/* ----- Refresh analytics when navigated back ----- */
// Re-fetch analytics data every 30s if page is active
setInterval(() => {
    const analyticsPage = document.getElementById('page-analytics');
    if (analyticsPage && analyticsPage.classList.contains('active')) {
        fetchAnalyticsData();
    }
}, 30000);

/* ============================================================
   AI CHAT QUERY ENGINE (ChatGPT-style with history + charts)
   ============================================================ */
let chatState = {
    sessionId: null,
    busy: false,
    sidebarOpen: true,
    chartInstances: {},  // canvas-id → Chart instance
    sessionsLoaded: false,
};

function generateId() {
    return 'chat-' + Date.now() + '-' + Math.random().toString(36).substring(2, 9);
}

/* ----- Sidebar ----- */
function toggleChatSidebar() {
    chatState.sidebarOpen = !chatState.sidebarOpen;
    const sb = document.getElementById('chatSidebar');
    const openBtn = document.getElementById('chatSidebarOpenBtn');
    if (chatState.sidebarOpen) {
        sb.classList.remove('collapsed');
        if (openBtn) openBtn.classList.remove('visible');
    } else {
        sb.classList.add('collapsed');
        if (openBtn) openBtn.classList.add('visible');
    }
}

async function loadChatSessions() {
    const data = await fetchAPI('/api/chat/sessions');
    if (!data?.sessions) return;
    renderSessionList(data.sessions);
    chatState.sessionsLoaded = true;
}

function renderSessionList(sessions) {
    const el = document.getElementById('chatSessionList');
    if (!sessions.length) {
        el.innerHTML = '<div class="empty-state" style="padding:20px;font-size:.78rem">No conversations yet</div>';
        return;
    }
    el.innerHTML = sessions.map(s => {
        const active = s.id === chatState.sessionId ? ' chat-session-active' : '';
        const date = fmtDate(s.updated_at || s.created_at);
        return `<div class="chat-session-item${active}" data-sid="${esc(s.id)}" onclick="loadChatSession('${esc(s.id)}')">
            <div class="chat-session-title">${esc(s.title || 'Untitled')}</div>
            <div class="chat-session-meta">
                <span>${date}</span>
                <span>${s.msg_count || 0} msgs</span>
            </div>
            <button class="chat-session-delete" onclick="event.stopPropagation();deleteChatSession('${esc(s.id)}')" title="Delete">
                <i class="fas fa-trash"></i>
            </button>
        </div>`;
    }).join('');
}

function startNewChat() {
    chatState.sessionId = generateId();
    const msgs = document.getElementById('chatMessages');
    // Reset to welcome screen
    document.getElementById('chatWelcome').style.display = 'flex';
    // Remove all messages except welcome
    Array.from(msgs.children).forEach(c => {
        if (c.id !== 'chatWelcome') c.remove();
    });
    // Destroy any existing charts
    Object.values(chatState.chartInstances).forEach(c => { try { c.destroy(); } catch(_){} });
    chatState.chartInstances = {};
    // Update sidebar active state
    document.querySelectorAll('.chat-session-item').forEach(el => el.classList.remove('chat-session-active'));
    document.getElementById('nlQueryInput').value = '';
    document.getElementById('nlQueryInput').focus();
}

async function loadChatSession(sessionId) {
    chatState.sessionId = sessionId;
    const data = await fetchAPI(`/api/chat/sessions/${sessionId}/messages`);
    if (!data?.messages) return;

    // Clear messages area
    const msgs = document.getElementById('chatMessages');
    document.getElementById('chatWelcome').style.display = 'none';
    Array.from(msgs.children).forEach(c => {
        if (c.id !== 'chatWelcome') c.remove();
    });
    Object.values(chatState.chartInstances).forEach(c => { try { c.destroy(); } catch(_){} });
    chatState.chartInstances = {};

    // Render each message
    for (const msg of data.messages) {
        if (msg.role === 'user') {
            appendUserBubble(msg.content, false);
        } else {
            let parsedData = {};
            try { parsedData = JSON.parse(msg.data_json || '{}'); } catch(_){}
            appendAssistantBubble(msg.content, msg.sql_query, parsedData, msg.chart_type, false);
        }
    }
    scrollChatBottom();

    // Highlight active session
    document.querySelectorAll('.chat-session-item').forEach(el => {
        el.classList.toggle('chat-session-active', el.dataset.sid === sessionId);
    });
}

async function deleteChatSession(sessionId) {
    if (!confirm('Delete this conversation?')) return;
    await fetch(`/api/chat/sessions/${sessionId}`, { method: 'DELETE' });
    if (chatState.sessionId === sessionId) startNewChat();
    loadChatSessions();
    showToast('Chat deleted', 'info');
}

/* ----- Chat Input ----- */
function setQuery(q) {
    const ta = document.getElementById('nlQueryInput');
    ta.value = q;
    ta.focus();
    autoResizeTextarea(ta);
}

function handleChatKeydown(e) {
    if (e.key === 'Enter' && !e.shiftKey) {
        e.preventDefault();
        submitNLQuery();
    }
}

function autoResizeTextarea(ta) {
    ta.style.height = 'auto';
    ta.style.height = Math.min(ta.scrollHeight, 150) + 'px';
}

// Auto-resize on input
document.addEventListener('DOMContentLoaded', () => {
    const ta = document.getElementById('nlQueryInput');
    if (ta) ta.addEventListener('input', () => autoResizeTextarea(ta));
});

/* ----- Submit Query ----- */
async function submitNLQuery() {
    const ta = document.getElementById('nlQueryInput');
    const question = ta.value.trim();
    if (!question || chatState.busy) return;

    // Init session if needed
    if (!chatState.sessionId) chatState.sessionId = generateId();

    chatState.busy = true;
    const btn = document.getElementById('nlQueryBtn');
    btn.disabled = true;
    btn.innerHTML = '<i class="fas fa-spinner fa-spin"></i>';

    // Hide welcome, show user message
    document.getElementById('chatWelcome').style.display = 'none';
    appendUserBubble(question, true);
    ta.value = '';
    autoResizeTextarea(ta);

    // Add thinking indicator
    const thinkingId = 'thinking-' + Date.now();
    appendThinkingBubble(thinkingId);
    scrollChatBottom();

    try {
        const resp = await fetch('/api/query', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ question, session_id: chatState.sessionId })
        });
        const data = await resp.json();

        // Remove thinking bubble
        const thinkEl = document.getElementById(thinkingId);
        if (thinkEl) thinkEl.remove();

        if (data.status === 'ok') {
            const columns = data.data?.columns || [];
            const rows = data.data?.rows || [];
            const hasData = columns.length > 0 && rows.length > 0;
            appendAssistantBubble(
                data.answer || data.message || 'No response received.',
                data.sql || '',
                hasData ? { columns, rows } : {},
                hasData ? (data.chart_hint || '') : '',
                true
            );
        } else {
            appendAssistantBubble(
                data.error || data.message || 'Something went wrong.',
                '', {}, '', true, true
            );
        }

        // Refresh session list
        loadChatSessions();
    } catch (e) {
        const thinkEl = document.getElementById(thinkingId);
        if (thinkEl) thinkEl.remove();
        appendAssistantBubble('Network error: ' + e.message, '', {}, '', true, true);
    } finally {
        chatState.busy = false;
        btn.disabled = false;
        btn.innerHTML = '<i class="fas fa-arrow-up"></i>';
        ta.focus();
    }
}

/* ----- Chat Bubbles ----- */
function appendUserBubble(text, scroll) {
    const msgs = document.getElementById('chatMessages');
    const div = document.createElement('div');
    div.className = 'chat-bubble chat-bubble-user';
    div.innerHTML = `<div class="chat-bubble-content">${esc(text)}</div>`;
    msgs.appendChild(div);
    if (scroll) scrollChatBottom();
}

function appendThinkingBubble(id) {
    const msgs = document.getElementById('chatMessages');
    const div = document.createElement('div');
    div.className = 'chat-bubble chat-bubble-assistant';
    div.id = id;
    div.innerHTML = `
        <div class="chat-avatar"><i class="fas fa-robot"></i></div>
        <div class="chat-bubble-content">
            <div class="chat-thinking">
                <div class="chat-thinking-dots">
                    <span></span><span></span><span></span>
                </div>
                <span class="chat-thinking-text">Analyzing your question...</span>
            </div>
        </div>`;
    msgs.appendChild(div);
}

function appendAssistantBubble(answer, sql, data, chartHint, scroll, isError) {
    const msgs = document.getElementById('chatMessages');
    const div = document.createElement('div');
    div.className = 'chat-bubble chat-bubble-assistant';

    const columns = data?.columns || [];
    const rows = data?.rows || [];
    const hasData = columns.length > 0 && rows.length > 0;
    const canChart = hasData && chartHint;
    const chartId = canChart ? 'qchart-' + Date.now() + '-' + Math.random().toString(36).substring(2,6) : '';
    const sqlId = 'sql-' + Date.now();
    const tableId = 'tbl-' + Date.now();

    let html = `<div class="chat-avatar"><i class="fas fa-robot"></i></div>
    <div class="chat-bubble-content">`;

    // Answer text
    if (isError) {
        html += `<div class="chat-answer chat-answer-error"><i class="fas fa-exclamation-circle"></i> ${esc(answer)}</div>`;
    } else {
        html += `<div class="chat-answer">${formatAnswer(answer)}</div>`;
    }

    // Chart
    if (canChart) {
        html += `<div class="chat-chart-wrap"><canvas id="${chartId}" height="220"></canvas></div>`;
    }

    // Data table (collapsible)
    if (hasData) {
        html += `<div class="chat-data-section">
            <button class="chat-data-toggle" onclick="this.parentElement.classList.toggle('open')">
                <i class="fas fa-table"></i> View Data (${rows.length} row${rows.length !== 1 ? 's' : ''})
                <i class="fas fa-chevron-down chat-toggle-arrow"></i>
            </button>
            <div class="chat-data-table-wrap" id="${tableId}">
                <table class="chat-data-table">
                    <thead><tr>${columns.map(c => `<th>${esc(c)}</th>`).join('')}</tr></thead>
                    <tbody>${rows.slice(0, 50).map(row =>
                        '<tr>' + columns.map(c => `<td>${esc(String(row[c] ?? ''))}</td>`).join('') + '</tr>'
                    ).join('')}</tbody>
                </table>
            </div>
        </div>`;
    }

    // SQL (collapsible)
    if (sql) {
        html += `<div class="chat-sql-section">
            <button class="chat-sql-toggle" onclick="this.parentElement.classList.toggle('open')">
                <i class="fas fa-code"></i> SQL Query
                <i class="fas fa-chevron-down chat-toggle-arrow"></i>
            </button>
            <div class="chat-sql-content" id="${sqlId}">
                <code>${esc(sql)}</code>
            </div>
        </div>`;
    }

    html += `</div>`;
    div.innerHTML = html;
    msgs.appendChild(div);

    // Render chart after DOM insertion
    if (canChart) {
        setTimeout(() => renderQueryChart(chartId, chartHint, columns, rows), 50);
    }

    if (scroll) scrollChatBottom();
}

function formatAnswer(text) {
    if (!text) return '';
    // Escape HTML first
    let html = esc(text);
    // Bold: **text**
    html = html.replace(/\*\*(.*?)\*\*/g, '<strong>$1</strong>');
    // Italic: *text* (but not inside bold)
    html = html.replace(/(?<!\*)\*(?!\*)(.+?)(?<!\*)\*(?!\*)/g, '<em>$1</em>');
    // Inline code: `text`
    html = html.replace(/`([^`]+)`/g, '<code class="chat-inline-code">$1</code>');
    // Numbered list items: 1. text
    html = html.replace(/^(\d+)\.\s+(.+)/gm, '<span class="chat-list-item"><span class="chat-list-num">$1.</span> $2</span>');
    // Bullet points: - text
    html = html.replace(/^[-•]\s+(.+)/gm, '<span class="chat-bullet">$1</span>');
    // Newlines
    html = html.replace(/\n/g, '<br>');
    return html;
}

function scrollChatBottom() {
    const msgs = document.getElementById('chatMessages');
    setTimeout(() => msgs.scrollTop = msgs.scrollHeight, 50);
}

/* ----- Chart Rendering ----- */
function renderQueryChart(canvasId, chartType, columns, rows) {
    const canvas = document.getElementById(canvasId);
    if (!canvas || !rows.length) return;

    // Determine label and value columns
    let labelCol = null, valueCols = [];
    for (const col of columns) {
        const val = rows[0][col];
        if (typeof val === 'number' || (typeof val === 'string' && !isNaN(Number(val)) && val !== '')) {
            valueCols.push(col);
        } else if (!labelCol) {
            labelCol = col;
        }
    }

    if (!valueCols.length) return;
    if (!labelCol && columns.length > 0) labelCol = columns[0];

    const labels = rows.slice(0, 30).map(r => String(r[labelCol] || '').substring(0, 25));

    const chartColors = [
        '#3b82f6', '#10b981', '#f59e0b', '#ef4444', '#8b5cf6',
        '#06b6d4', '#ec4899', '#14b8a6', '#f97316', '#6366f1',
        '#84cc16', '#d946ef',
    ];

    const isDoughnut = chartType === 'doughnut' || chartType === 'pie';

    let datasets;
    if (isDoughnut) {
        const vals = rows.slice(0, 30).map(r => Number(r[valueCols[0]]) || 0);
        datasets = [{
            data: vals,
            backgroundColor: chartColors.slice(0, vals.length),
            borderWidth: 0,
        }];
    } else {
        datasets = valueCols.map((vc, i) => ({
            label: vc,
            data: rows.slice(0, 30).map(r => Number(r[vc]) || 0),
            backgroundColor: chartColors[i % chartColors.length] + (chartType === 'bar' ? 'cc' : '33'),
            borderColor: chartColors[i % chartColors.length],
            borderWidth: chartType === 'line' ? 2 : 1,
            tension: 0.3,
            fill: chartType === 'line',
            pointRadius: chartType === 'line' ? 3 : 0,
        }));
    }

    // Destroy existing if any
    if (chatState.chartInstances[canvasId]) {
        try { chatState.chartInstances[canvasId].destroy(); } catch(_){}
    }

    chatState.chartInstances[canvasId] = new Chart(canvas, {
        type: isDoughnut ? 'doughnut' : chartType || 'bar',
        data: { labels, datasets },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    display: isDoughnut || valueCols.length > 1,
                    position: isDoughnut ? 'right' : 'top',
                    labels: { color: '#94a3b8', font: { size: 11 } }
                },
                tooltip: {
                    backgroundColor: '#1e293b',
                    titleColor: '#e2e8f0',
                    bodyColor: '#cbd5e1',
                    borderColor: '#334155',
                    borderWidth: 1,
                }
            },
            scales: isDoughnut ? {} : {
                x: {
                    ticks: { color: '#64748b', font: { size: 10 }, maxRotation: 45 },
                    grid: { color: '#1e2d42' },
                },
                y: {
                    ticks: { color: '#64748b', font: { size: 10 } },
                    grid: { color: '#1e2d42' },
                    beginAtZero: true,
                }
            }
        }
    });
}

/* ----- Lazy-load on page visit ----- */
document.addEventListener('DOMContentLoaded', () => {
    // Hook into page navigation for chat + response lazy-loading
    const _origShow = showPage;
    showPage = function(pageId) {
        _origShow(pageId);
        if (pageId === 'query' && !chatState.sessionsLoaded) {
            loadChatSessions();
            if (!chatState.sessionId) chatState.sessionId = generateId();
        }
        if (pageId === 'response' && !responseLoaded) {
            responseLoaded = true;
            fetchResponseData();
        }
        if (pageId === 'response') fetchResponseData();
    };
});


/* ============================================================
   RESPONSE ENGINE
   ============================================================ */
let responseLoaded = false;

async function fetchResponseData() {
    const [summary, pending, history] = await Promise.all([
        fetchAPI('/api/response/summary'),
        fetchAPI('/api/response/pending'),
        fetchAPI('/api/response/history'),
    ]);

    if (summary?.summary) updateResponseStats(summary.summary);
    if (pending?.actions) renderPendingActions(pending.actions);
    if (history?.actions) renderActionHistory(history.actions);
    if (pending?.actions) updatePendingBadge(pending.actions.length);
    // Also render blocked/rate-limited from summary
    if (summary?.summary) {
        renderBlockedMacs(summary.summary.blocked_macs || []);
        renderRateLimited(summary.summary.rate_limited || []);
    }
}

function updateResponseStats(s) {
    setText('respTotal', s.total_actions || 0);
    setText('respPending', s.pending_approval || 0);
    setText('respAutoResolved', s.auto_resolved || 0);
    setText('respFailed', s.failed || 0);
    setText('respDenied', s.denied || 0);
}

function renderBlockedMacs(macs) {
    const el = document.getElementById('blockedMacsList');
    if (!macs.length) { el.innerHTML = '<div class="empty-state">No MACs blocked</div>'; return; }
    el.innerHTML = macs.map(m => `<div class="blocked-item"><code>${esc(m)}</code></div>`).join('');
}

function renderRateLimited(items) {
    const el = document.getElementById('rateLimitedList');
    if (!items.length) { el.innerHTML = '<div class="empty-state">No rate limiting active</div>'; return; }
    el.innerHTML = items.map(m => `<div class="blocked-item"><code>${esc(m)}</code></div>`).join('');
}

function renderPendingActions(actions) {
    const el = document.getElementById('pendingActionsList');
    if (!actions || !actions.length) {
        el.innerHTML = '<div class="empty-state"><i class="fas fa-check-circle" style="color:var(--green);margin-right:6px"></i> No actions pending approval — all clear</div>';
        return;
    }
    el.innerHTML = actions.map(a => `
        <div class="action-card action-pending-card">
            <div class="action-card-top">
                <span class="severity-tag ${(a.severity || 'medium').toLowerCase()}">${esc(a.severity || 'MEDIUM')}</span>
                <span class="action-type-tag">${esc(a.action_type || a.type || '--')}</span>
                <span class="action-finding-type">${esc(a.finding_type || '')}</span>
                <span class="action-time">${fmtDateTime(a.created_at || a.timestamp)}</span>
            </div>
            <div class="action-card-detail">
                <strong>Reason:</strong> ${esc(a.description || a.reason || 'Automatic detection')}
            </div>
            ${a.target ? `<div class="action-card-detail"><strong>Target:</strong> <code>${esc(a.target)}</code></div>` : ''}
            ${a.details ? `<div class="action-card-detail"><strong>Details:</strong> ${esc(typeof a.details === 'string' ? a.details : JSON.stringify(a.details))}</div>` : ''}
            <div class="action-card-buttons">
                <button class="approve-btn" onclick="approveAction('${esc(a.id)}')"><i class="fas fa-check"></i> Approve &amp; Execute</button>
                <button class="deny-btn" onclick="denyAction('${esc(a.id)}')"><i class="fas fa-times"></i> Deny</button>
            </div>
        </div>
    `).join('');
}

function renderActionHistory(actions) {
    const tbody = document.getElementById('actionHistoryBody');
    if (!actions || !actions.length) {
        tbody.innerHTML = '<tr><td colspan="7" class="empty-state">No actions yet</td></tr>';
        return;
    }
    tbody.innerHTML = actions.slice(0, 100).map(a => {
        const sev = (a.severity || 'medium').toLowerCase();
        const status = (a.status || 'unknown').toLowerCase();
        const statusClass = status === 'completed' ? 'color-green' : status === 'failed' ? 'color-red' : status === 'pending' ? 'color-yellow' : status === 'denied' ? 'color-red' : '';
        return `<tr>
            <td style="font-size:.72rem;font-family:monospace">${esc(String(a.id || '').substring(0, 8))}</td>
            <td>${esc(a.action_type || a.type || '--')}</td>
            <td><code style="font-size:.72rem">${esc(a.target || '--')}</code></td>
            <td><span class="severity-tag ${sev}">${esc(a.severity || 'MEDIUM')}</span></td>
            <td class="${statusClass}" style="font-weight:600;text-transform:uppercase;font-size:.72rem">${esc(a.status || 'unknown')}</td>
            <td style="font-size:.72rem;max-width:200px;overflow:hidden;text-overflow:ellipsis">${esc(a.result || '--')}</td>
            <td style="font-size:.72rem">${fmtDateTime(a.created_at || a.timestamp)}</td>
        </tr>`;
    }).join('');
}

async function approveAction(actionId) {
    if (!confirm('Approve and execute this action?')) return;
    try {
        const resp = await fetch(`/api/response/${actionId}/approve`, { method: 'POST' });
        const data = await resp.json();
        if (data.success) {
            showToast('Action approved and executing', 'success');
            fetchResponseData();
        } else {
            showToast(data.error || 'Failed to approve', 'error');
        }
    } catch (e) {
        showToast('Network error: ' + e.message, 'error');
    }
}

async function denyAction(actionId) {
    if (!confirm('Deny this action?')) return;
    try {
        const resp = await fetch(`/api/response/${actionId}/deny`, { method: 'POST' });
        const data = await resp.json();
        if (data.success) {
            showToast('Action denied', 'info');
            fetchResponseData();
        } else {
            showToast(data.error || 'Failed to deny', 'error');
        }
    } catch (e) {
        showToast('Network error: ' + e.message, 'error');
    }
}

function updatePendingBadge(count) {
    const badge = document.getElementById('navPendingBadge');
    const pendingBadge = document.getElementById('pendingCountBadge');
    if (badge) {
        badge.textContent = count;
        badge.style.display = count > 0 ? 'inline-flex' : 'none';
    }
    if (pendingBadge) pendingBadge.textContent = count;
}

/* ----- Toast notification ----- */
function showToast(msg, type) {
    const existing = document.querySelector('.toast-notification');
    if (existing) existing.remove();

    const toast = document.createElement('div');
    toast.className = `toast-notification toast-${type || 'info'}`;
    toast.innerHTML = `<i class="fas fa-${type === 'success' ? 'check-circle' : type === 'error' ? 'times-circle' : 'info-circle'}"></i> ${esc(msg)}`;
    document.body.appendChild(toast);
    setTimeout(() => toast.classList.add('toast-show'), 10);
    setTimeout(() => { toast.classList.remove('toast-show'); setTimeout(() => toast.remove(), 300); }, 4000);
}


/* ============================================================
   PDF REPORT GENERATION
   ============================================================ */
async function generatePDFReport() {
    const btn = document.getElementById('generateReportBtn');
    const status = document.getElementById('reportStatus');
    btn.disabled = true;
    btn.innerHTML = '<i class="fas fa-spinner fa-spin"></i> Generating Report...';
    status.textContent = 'This may take a few seconds...';

    try {
        const resp = await fetch('/api/report/generate', { method: 'POST' });
        if (resp.ok) {
            const blob = await resp.blob();
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = `WirelessGuard_Report_${new Date().toISOString().slice(0,10)}.pdf`;
            document.body.appendChild(a);
            a.click();
            a.remove();
            URL.revokeObjectURL(url);
            status.innerHTML = '<i class="fas fa-check-circle" style="color:var(--green)"></i> Report downloaded successfully';
            showToast('PDF report downloaded', 'success');
        } else {
            const err = await resp.json().catch(() => ({}));
            status.innerHTML = `<i class="fas fa-times-circle" style="color:var(--red)"></i> ${esc(err.error || 'Failed to generate report')}`;
            showToast('Report generation failed', 'error');
        }
    } catch (e) {
        status.innerHTML = `<i class="fas fa-times-circle" style="color:var(--red)"></i> Network error`;
        showToast('Network error generating report', 'error');
    } finally {
        btn.disabled = false;
        btn.innerHTML = '<i class="fas fa-file-pdf"></i> Generate PDF Report';
    }
}


/* ----- SocketIO: response engine events ----- */
document.addEventListener('DOMContentLoaded', () => {
    if (typeof io !== 'undefined') {
        const _initSock = () => {
            if (!socket) return;
            socket.on('action_pending', () => {
                fetchResponseData();
                showToast('New action pending approval', 'info');
            });
            socket.on('action_completed', d => {
                fetchResponseData();
                showToast(`Action completed: ${d?.action_type || 'unknown'}`, 'success');
            });
            socket.on('action_denied', () => fetchResponseData());
            socket.on('action_failed', d => {
                fetchResponseData();
                showToast(`Action failed: ${d?.error || 'unknown'}`, 'error');
            });
        };
        // Wait a tick for socket to be initialized
        setTimeout(_initSock, 500);
    }
});

/* ----- Periodic refresh for pending badge ----- */
setInterval(async () => {
    const data = await fetchAPI('/api/response/pending');
    if (data?.actions) updatePendingBadge(data.actions.length);
}, 15000);
