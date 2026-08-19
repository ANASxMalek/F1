/**
 * PhishGuard AI — Frontend Logic
 * Features: single scan, bulk scan, scan history, copy/share report, theme toggle
 */

// ─────────────────────────────────────────────────────────────────────────────
// DOM References
// ─────────────────────────────────────────────────────────────────────────────
const urlInput        = document.getElementById('urlInput');
const analyseBtn      = document.getElementById('analyseBtn');
const clearBtn        = document.getElementById('clearBtn');
const loadingSection  = document.getElementById('loadingSection');
const errorSection    = document.getElementById('errorSection');
const errorText       = document.getElementById('errorText');
const resultSection   = document.getElementById('resultSection');
const analyseAgainBtn = document.getElementById('analyseAgainBtn');
const toggleFeatures  = document.getElementById('toggleFeatures');
const featureTable    = document.getElementById('featureTable');
const featureBody     = document.getElementById('featureBody');
const themeToggle     = document.getElementById('themeToggle');
const toast           = document.getElementById('toast');

// Result elements
const verdictBanner  = document.getElementById('verdictBanner');
const verdictIcon    = document.getElementById('verdictIcon');
const verdictText    = document.getElementById('verdictText');
const verdictUrl     = document.getElementById('verdictUrl');
const ringFill       = document.getElementById('ringFill');
const ringValue      = document.getElementById('ringValue');
const phishProb      = document.getElementById('phishProb');
const legitProb      = document.getElementById('legitProb');
const phishBar       = document.getElementById('phishBar');
const legitBar       = document.getElementById('legitBar');
const riskLevel      = document.getElementById('riskLevel');
const insightsList   = document.getElementById('insightsList');
const copyReportBtn  = document.getElementById('copyReportBtn');
const shareBtn       = document.getElementById('shareBtn');

// Bulk scan elements — declared inside the bulk scanner section below
// (bulkInput, bulkScanBtn, etc. are initialised when that block runs)

// History elements
const historyList     = document.getElementById('historyList');
const clearHistoryBtn = document.getElementById('clearHistoryBtn');

// Internal state
let lastResult = null;

// ─────────────────────────────────────────────────────────────────────────────
// Theme Toggle
// ─────────────────────────────────────────────────────────────────────────────
const THEME_KEY = 'phishguard_theme';

function applyTheme(theme, save = true) {
    document.documentElement.setAttribute('data-theme', theme);
    if (themeToggle) {
        themeToggle.textContent = theme === 'dark' ? '🌙' : '☀️';
        themeToggle.setAttribute('aria-label', theme === 'dark' ? 'Switch to light mode' : 'Switch to dark mode');
    }
    if (save) localStorage.setItem(THEME_KEY, theme);
}

// Apply saved theme immediately (no flash — HTML already has data-theme="dark" as default)
const savedTheme = localStorage.getItem(THEME_KEY) || 'dark';
applyTheme(savedTheme, false);

themeToggle.addEventListener('click', () => {
    const current = document.documentElement.getAttribute('data-theme');
    applyTheme(current === 'dark' ? 'light' : 'dark');
});

// ─────────────────────────────────────────────────────────────────────────────
// Toast Notifications
// ─────────────────────────────────────────────────────────────────────────────
let toastTimer = null;

function showToast(message, type = 'info', duration = 2800) {
    toast.textContent = message;
    toast.className = `toast toast-${type} show`;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => {
        toast.classList.remove('show');
    }, duration);
}

// ─────────────────────────────────────────────────────────────────────────────
// URL Input Helpers
// ─────────────────────────────────────────────────────────────────────────────
urlInput.addEventListener('input', () => {
    clearBtn.style.display = urlInput.value.length > 0 ? 'block' : 'none';
});

urlInput.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') analyseURL();
});

clearBtn.addEventListener('click', () => {
    urlInput.value = '';
    clearBtn.style.display = 'none';
    urlInput.focus();
    hideAll();
});

// Example chips
document.querySelectorAll('.example-chip').forEach(chip => {
    chip.addEventListener('click', () => {
        urlInput.value = chip.dataset.url;
        clearBtn.style.display = 'block';
        urlInput.focus();
        analyseURL();
    });
});

// Main button
analyseBtn.addEventListener('click', analyseURL);

// Analyse Again button
analyseAgainBtn.addEventListener('click', () => {
    hideAll();
    urlInput.value = '';
    clearBtn.style.display = 'none';
    urlInput.focus();
    window.scrollTo({ top: 0, behavior: 'smooth' });
});

// Toggle feature table
toggleFeatures.addEventListener('click', () => {
    const visible = featureTable.style.display !== 'none';
    featureTable.style.display = visible ? 'none' : 'block';
    toggleFeatures.textContent = visible ? 'Show Details' : 'Hide Details';
});

// ─────────────────────────────────────────────────────────────────────────────
// Single URL Analysis
// ─────────────────────────────────────────────────────────────────────────────
async function analyseURL(prefillUrl) {
    const url = (prefillUrl || urlInput.value).trim();

    if (prefillUrl) {
        urlInput.value = prefillUrl;
        clearBtn.style.display = 'block';
    }

    if (!url) {
        showError('Please enter a URL to analyse.');
        return;
    }

    setLoading(true);

    try {
        const response = await fetch('/predict', {
            method:  'POST',
            headers: { 'Content-Type': 'application/json' },
            body:    JSON.stringify({ url })
        });

        const data = await response.json();

        if (!data.success) {
            showError(data.error || 'An unexpected error occurred.');
            return;
        }

        lastResult = data;
        renderResult(data);
        addToHistory(data);

    } catch (err) {
        showError('Could not connect to the server. Make sure the Flask app is running.');
    } finally {
        setLoading(false);
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Render Single Result
// ─────────────────────────────────────────────────────────────────────────────
function renderResult(data) {
    hideAll();

    const isPhishing = data.is_phishing;

    // Verdict banner
    verdictBanner.className = `verdict-banner ${isPhishing ? 'phishing-banner' : 'safe-banner'}`;
    verdictBanner.style.borderColor = data.risk_color;
    verdictBanner.style.background  = `${data.risk_color}10`;

    verdictIcon.textContent = data.risk_icon;
    verdictText.textContent = data.prediction;
    verdictText.style.color = data.risk_color;
    verdictUrl.textContent  = data.url;

    // Confidence ring
    const circumference = 314;
    const offset        = circumference - (data.confidence / 100) * circumference;
    ringFill.style.strokeDashoffset = offset;
    ringFill.style.stroke           = data.risk_color;
    ringValue.textContent           = `${data.confidence}%`;
    ringValue.style.color           = data.risk_color;

    // Stats
    phishProb.textContent = `${data.phishing_probability}%`;
    legitProb.textContent = `${data.legitimate_probability}%`;
    phishBar.style.width  = `${data.phishing_probability}%`;
    legitBar.style.width  = `${data.legitimate_probability}%`;
    riskLevel.textContent = data.risk_level;
    riskLevel.style.color = data.risk_color;

    // Insights
    insightsList.innerHTML = '';
    if (data.insights.length === 0) {
        insightsList.innerHTML = `
            <li class="insight-item safe">
                <span class="insight-icon">✅</span>
                <span>No suspicious indicators detected in this URL.</span>
            </li>`;
    } else {
        data.insights.forEach(insight => {
            const li = document.createElement('li');
            li.className = `insight-item ${insight.type}`;
            li.innerHTML = `<span class="insight-icon">${insightIcon(insight.type)}</span><span>${insight.text}</span>`;
            insightsList.appendChild(li);
        });
    }

    // Feature table
    featureBody.innerHTML = '';
    featureTable.style.display = 'none';
    toggleFeatures.textContent = 'Show Details';
    data.features.forEach(f => {
        const indicator = featureIndicator(f.name, f.value);
        const tr = document.createElement('tr');
        tr.innerHTML = `
            <td>${f.name}</td>
            <td>${f.value}</td>
            <td><span class="tag ${indicator.cls}">${indicator.label}</span></td>`;
        featureBody.appendChild(tr);
    });

    // Show result
    resultSection.style.display = 'block';
    resultSection.scrollIntoView({ behavior: 'smooth', block: 'start' });
}

// ─────────────────────────────────────────────────────────────────────────────
// Copy Report
// ─────────────────────────────────────────────────────────────────────────────
copyReportBtn.addEventListener('click', () => {
    if (!lastResult) return;

    const d = lastResult;
    const insightLines = d.insights.map(i => `  • ${i.text}`).join('\n') || '  • No suspicious indicators.';
    const report = [
        '=== PhishGuard AI Report ===',
        `URL:          ${d.url}`,
        `Verdict:      ${d.prediction}`,
        `Risk Level:   ${d.risk_level}`,
        `Confidence:   ${d.confidence}%`,
        `Phishing:     ${d.phishing_probability}%`,
        `Legitimate:   ${d.legitimate_probability}%`,
        '',
        'Security Insights:',
        insightLines,
        '',
        `Scanned:      ${new Date().toLocaleString()}`,
        '==========================',
    ].join('\n');

    navigator.clipboard.writeText(report)
        .then(() => {
            copyReportBtn.classList.add('success');
            showToast('Report copied to clipboard!', 'success');
            setTimeout(() => copyReportBtn.classList.remove('success'), 2000);
        })
        .catch(() => showToast('Could not copy — try manually.', 'error'));
});

// ─────────────────────────────────────────────────────────────────────────────
// Share via URL param
// ─────────────────────────────────────────────────────────────────────────────
shareBtn.addEventListener('click', () => {
    if (!lastResult) return;
    const shareUrl = `${location.origin}${location.pathname}?url=${encodeURIComponent(lastResult.url)}`;
    navigator.clipboard.writeText(shareUrl)
        .then(() => showToast('Share link copied!', 'success'))
        .catch(() => showToast('Could not copy link.', 'error'));
});

// Auto-analyse from URL param on page load
window.addEventListener('DOMContentLoaded', () => {
    const params = new URLSearchParams(location.search);
    const urlParam = params.get('url');
    if (urlParam) {
        analyseURL(urlParam);
    }
});

// ─────────────────────────────────────────────────────────────────────────────
// Bulk URL Scanner — tabs, file upload, drag-drop, filter, progress
// ─────────────────────────────────────────────────────────────────────────────
const bulkInput          = document.getElementById('bulkInput');
const bulkScanBtn        = document.getElementById('bulkScanBtn');
const bulkClearBtn       = document.getElementById('bulkClearBtn');
const bulkPasteSampleBtn = document.getElementById('bulkPasteSampleBtn');
const bulkCount          = document.getElementById('bulkCount');
const bulkLimitWarn      = document.getElementById('bulkLimitWarn');
const bulkProgress       = document.getElementById('bulkProgress');
const bulkProgressFill   = document.getElementById('bulkProgressFill');
const bulkProgressText   = document.getElementById('bulkProgressText');
const bulkSummary        = document.getElementById('bulkSummary');
const bulkResultsToolbar = document.getElementById('bulkResultsToolbar');
const bulkResults        = document.getElementById('bulkResults');
const bulkEmptyFilter    = document.getElementById('bulkEmptyFilter');
const bulkBody           = document.getElementById('bulkBody');
const sumTotal           = document.getElementById('sumTotal');
const sumPhishing        = document.getElementById('sumPhishing');
const sumLegit           = document.getElementById('sumLegit');
const sumErrors          = document.getElementById('sumErrors');
const exportCsvBtn       = document.getElementById('exportCsvBtn');
const dropZone           = document.getElementById('dropZone');
const fileInput          = document.getElementById('fileInput');
const selectFileBtn      = document.getElementById('selectFileBtn');
const fileInfo           = document.getElementById('fileInfo');
const fileName           = document.getElementById('fileName');
const fileUrlCount       = document.getElementById('fileUrlCount');
const removeFileBtn      = document.getElementById('removeFileBtn');

let bulkData        = [];
let activeTab       = 'paste';   // 'paste' | 'file'
let fileUrlList     = [];        // URLs loaded from file
let activeFilter    = 'all';

const SAMPLE_URLS = [
    'https://www.google.com',
    'https://www.github.com',
    'https://www.amazon.com',
    'http://paypal-secure-login.com/verify',
    'http://192.168.1.1/admin/login',
    'http://amazon.com-login.verify.tk',
].join('\n');

// ── Tabs ──────────────────────────────────────────────────────────────────────
document.querySelectorAll('.bulk-tab').forEach(tab => {
    tab.addEventListener('click', () => {
        document.querySelectorAll('.bulk-tab').forEach(t => t.classList.remove('active'));
        tab.classList.add('active');
        activeTab = tab.dataset.tab;

        document.getElementById('bulkTabPaste').style.display = activeTab === 'paste' ? 'block' : 'none';
        document.getElementById('bulkTabFile').style.display  = activeTab === 'file'  ? 'block' : 'none';

        // Fix: set active class properly
        document.getElementById('bulkTabPaste').classList.toggle('active', activeTab === 'paste');
        document.getElementById('bulkTabFile').classList.toggle('active',  activeTab === 'file');

        refreshBulkCount();
    });
});

// ── Paste tab ─────────────────────────────────────────────────────────────────
bulkInput.addEventListener('input', refreshBulkCount);

bulkClearBtn.addEventListener('click', () => {
    bulkInput.value = '';
    refreshBulkCount();
    resetBulkResults();
});

bulkPasteSampleBtn.addEventListener('click', () => {
    bulkInput.value = SAMPLE_URLS;
    refreshBulkCount();
    bulkInput.focus();
});

// ── File tab ──────────────────────────────────────────────────────────────────
// The hidden <input type="file"> covers the whole drop zone.
// selectFileBtn is pointer-events:none inside the zone so clicks pass through.
fileInput.addEventListener('change', () => {
    if (fileInput.files[0]) handleFile(fileInput.files[0]);
});

// Drag & drop
dropZone.addEventListener('dragover', e => {
    e.preventDefault();
    dropZone.classList.add('drag-over');
});
dropZone.addEventListener('dragleave', () => dropZone.classList.remove('drag-over'));
dropZone.addEventListener('drop', e => {
    e.preventDefault();
    dropZone.classList.remove('drag-over');
    if (e.dataTransfer.files[0]) handleFile(e.dataTransfer.files[0]);
});

removeFileBtn.addEventListener('click', () => {
    fileUrlList = [];
    fileInput.value = '';
    fileInfo.style.display  = 'none';
    dropZone.style.display  = '';
    refreshBulkCount();
    resetBulkResults();
});

function handleFile(file) {
    if (!file.name.match(/\.(txt|csv)$/i)) {
        showToast('Only .txt or .csv files are supported.', 'error');
        return;
    }
    const reader = new FileReader();
    reader.onload = e => {
        fileUrlList = e.target.result
            .split('\n')
            .map(l => l.trim())
            .filter(l => l.length > 0 && !l.startsWith('#'));

        fileName.textContent     = file.name;
        fileUrlCount.textContent = `${fileUrlList.length} URL${fileUrlList.length !== 1 ? 's' : ''} found`;
        fileInfo.style.display   = 'flex';
        dropZone.style.display   = 'none';
        refreshBulkCount();
    };
    reader.readAsText(file);
}

// ── URL count & button state ──────────────────────────────────────────────────
function getActiveUrls() {
    if (activeTab === 'file') return fileUrlList.slice(0, 50);
    return bulkInput.value
        .split('\n')
        .map(u => u.trim())
        .filter(u => u.length > 0);
}

function refreshBulkCount() {
    const urls = getActiveUrls();
    const count = Math.min(urls.length, 50);
    bulkCount.textContent = count;
    bulkLimitWarn.style.display = urls.length > 50 ? 'inline' : 'none';
    bulkScanBtn.disabled = count === 0;
}

refreshBulkCount();

// ── Scan ──────────────────────────────────────────────────────────────────────
bulkScanBtn.addEventListener('click', runBulkScan);

async function runBulkScan() {
    const allUrls = getActiveUrls();
    const urls = allUrls.slice(0, 50);

    if (urls.length === 0) {
        showToast('Add at least one URL to scan.', 'error');
        return;
    }

    resetBulkResults();

    // Start progress UI
    bulkProgress.style.display = 'block';
    bulkProgressFill.style.width = '0%';
    bulkProgressText.textContent = `Scanning 0 / ${urls.length}…`;
    bulkScanBtn.disabled = true;
    bulkScanBtn.classList.add('loading');
    bulkScanBtn.querySelector('.btn-text').textContent = 'Scanning…';

    // Fake smooth progress while waiting
    let fakeProgress = 0;
    const fakeTimer = setInterval(() => {
        fakeProgress = Math.min(fakeProgress + 3, 85);
        bulkProgressFill.style.width = `${fakeProgress}%`;
    }, 120);

    try {
        const response = await fetch('/bulk_predict', {
            method:  'POST',
            headers: { 'Content-Type': 'application/json' },
            body:    JSON.stringify({ urls })
        });

        const data = await response.json();

        clearInterval(fakeTimer);
        bulkProgressFill.style.width = '100%';
        bulkProgressText.textContent = `Scanned ${urls.length} URL${urls.length !== 1 ? 's' : ''}`;

        if (!data.success) {
            showToast(data.error || 'Bulk scan failed.', 'error');
            return;
        }

        bulkData = data.results;
        setTimeout(() => {
            bulkProgress.style.display = 'none';
            renderBulkResults(data);
        }, 500);

    } catch (err) {
        clearInterval(fakeTimer);
        bulkProgress.style.display = 'none';
        showToast('Could not connect to the server.', 'error');
    } finally {
        bulkScanBtn.classList.remove('loading');
        bulkScanBtn.querySelector('.btn-text').textContent = 'Scan All';
        refreshBulkCount();
    }
}

function renderBulkResults(data) {
    const { results, summary } = data;

    // Summary cards
    sumTotal.textContent    = summary.total;
    sumPhishing.textContent = summary.phishing;
    sumLegit.textContent    = summary.legit;
    sumErrors.textContent   = summary.errors;
    bulkSummary.style.display = 'grid';

    // Table rows
    bulkBody.innerHTML = '';
    results.forEach((r, idx) => {
        const tr = document.createElement('tr');
        tr.dataset.type = r.success ? (r.is_phishing ? 'phishing' : 'legit') : 'error';

        if (!r.success) {
            tr.innerHTML = `
                <td style="color:var(--text-muted)">${idx + 1}</td>
                <td class="bulk-url-cell" title="${escHtml(r.url)}">${escHtml(r.url)}</td>
                <td><span class="verdict-tag verdict-error">⚠ Error</span></td>
                <td style="color:var(--text-muted)">—</td>
                <td>—</td>
                <td>—</td>`;
        } else {
            const verdictCls = r.is_phishing ? 'verdict-phishing' : 'verdict-legit';
            const verdictLbl = r.is_phishing ? '🚨 Phishing' : '✅ Legit';
            const probColor  = r.is_phishing ? 'var(--danger)' : 'var(--safe)';
            tr.innerHTML = `
                <td style="color:var(--text-muted)">${idx + 1}</td>
                <td class="bulk-url-cell" title="${escHtml(r.url)}">${escHtml(r.url)}</td>
                <td><span class="verdict-tag ${verdictCls}">${verdictLbl}</span></td>
                <td>
                    <span style="color:${probColor};font-weight:700">${r.phishing_probability}%</span>
                    <div style="height:3px;background:var(--border);border-radius:2px;margin-top:4px;width:64px">
                        <div style="height:100%;width:${r.phishing_probability}%;background:${probColor};border-radius:2px"></div>
                    </div>
                </td>
                <td><span class="tag ${riskTag(r.risk_level)}">${r.risk_level}</span></td>
                <td>
                    <button class="load-single-btn" data-url="${escHtml(r.url)}">
                        Inspect →
                    </button>
                </td>`;
        }
        bulkBody.appendChild(tr);
    });

    // Wire inspect buttons
    bulkBody.querySelectorAll('.load-single-btn').forEach(btn => {
        btn.addEventListener('click', () => {
            window.scrollTo({ top: 0, behavior: 'smooth' });
            setTimeout(() => analyseURL(btn.dataset.url), 300);
        });
    });

    // Show toolbar + table
    bulkResultsToolbar.style.display = 'flex';
    bulkResults.style.display = 'block';
    bulkEmptyFilter.style.display = 'none';

    // Reset filter to "all"
    setFilter('all');

    bulkResults.scrollIntoView({ behavior: 'smooth', block: 'nearest' });

    const msg = summary.phishing > 0
        ? `⚠ ${summary.phishing} phishing URL${summary.phishing > 1 ? 's' : ''} found out of ${summary.total}`
        : `✅ All ${summary.total} URLs appear legitimate`;
    showToast(msg, summary.phishing > 0 ? 'error' : 'success', 3500);
}

function resetBulkResults() {
    bulkSummary.style.display        = 'none';
    bulkResultsToolbar.style.display = 'none';
    bulkResults.style.display        = 'none';
    bulkEmptyFilter.style.display    = 'none';
    bulkProgress.style.display       = 'none';
    bulkBody.innerHTML               = '';
    bulkData                         = [];
}

// ── Filter buttons ────────────────────────────────────────────────────────────
document.querySelectorAll('.filter-btn').forEach(btn => {
    btn.addEventListener('click', () => setFilter(btn.dataset.filter));
});

function setFilter(filter) {
    activeFilter = filter;

    document.querySelectorAll('.filter-btn').forEach(btn => {
        btn.classList.toggle('active', btn.dataset.filter === filter);
    });

    const rows = bulkBody.querySelectorAll('tr');
    let visible = 0;
    rows.forEach(tr => {
        const show = filter === 'all' || tr.dataset.type === filter;
        tr.classList.toggle('row-hidden', !show);
        if (show) visible++;
    });

    bulkEmptyFilter.style.display = visible === 0 ? 'flex' : 'none';
    bulkResults.style.display     = visible > 0  ? 'block' : 'none';
}

// ── Export CSV ────────────────────────────────────────────────────────────────
exportCsvBtn.addEventListener('click', () => {
    if (!bulkData.length) return;

    const headers = ['#', 'URL', 'Verdict', 'Phishing %', 'Legit %', 'Risk Level', 'Confidence %'];
    const rows = bulkData.map((r, i) => {
        if (!r.success) return [i + 1, `"${r.url}"`, 'Error', '', '', '', ''];
        return [
            i + 1,
            `"${r.url}"`,
            r.prediction,
            r.phishing_probability,
            r.legitimate_probability,
            r.risk_level,
            r.confidence,
        ];
    });

    const csv = [headers.join(','), ...rows.map(r => r.join(','))].join('\n');
    const blob = new Blob([csv], { type: 'text/csv' });
    const link = document.createElement('a');
    link.href = URL.createObjectURL(blob);
    link.download = `phishguard_bulk_${Date.now()}.csv`;
    link.click();
    showToast('CSV exported!', 'success');
});

function riskTag(level) {
    const map = { High: 'tag-danger', Medium: 'tag-danger', Low: 'tag-neutral', Safe: 'tag-safe' };
    return map[level] || 'tag-neutral';
}

function escHtml(str) {
    return String(str)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;');
}

// ─────────────────────────────────────────────────────────────────────────────
// Scan History (localStorage)
// ─────────────────────────────────────────────────────────────────────────────
const HISTORY_KEY  = 'phishguard_history';
const MAX_HISTORY  = 20;

function loadHistory() {
    try {
        return JSON.parse(localStorage.getItem(HISTORY_KEY)) || [];
    } catch {
        return [];
    }
}

function saveHistory(history) {
    localStorage.setItem(HISTORY_KEY, JSON.stringify(history));
}

function addToHistory(data) {
    const history = loadHistory();

    // Remove duplicate URL if it already exists
    const filtered = history.filter(h => h.url !== data.url);

    const entry = {
        url:             data.url,
        prediction:      data.prediction,
        is_phishing:     data.is_phishing,
        risk_level:      data.risk_level,
        risk_color:      data.risk_color,
        risk_icon:       data.risk_icon,
        confidence:      data.confidence,
        phishing_probability: data.phishing_probability,
        timestamp:       Date.now(),
    };

    filtered.unshift(entry);
    saveHistory(filtered.slice(0, MAX_HISTORY));
    renderHistory();
}

function removeFromHistory(url) {
    const history = loadHistory().filter(h => h.url !== url);
    saveHistory(history);
    renderHistory();
}

function renderHistory() {
    const history = loadHistory();
    historyList.innerHTML = '';

    if (history.length === 0) {
        historyList.innerHTML = `<p class="empty-state">No scans yet. Analyse a URL to get started.</p>`;
        return;
    }

    history.forEach(entry => {
        const item = document.createElement('div');
        item.className = 'history-item';

        const verdictCls = entry.is_phishing ? 'hv-phishing' : 'hv-legit';
        const timeAgo    = formatTimeAgo(entry.timestamp);

        item.innerHTML = `
            <span class="history-icon">${entry.risk_icon}</span>
            <div class="history-info">
                <div class="history-url" title="${entry.url}">${entry.url}</div>
                <div class="history-meta">${timeAgo} · ${entry.confidence}% confidence</div>
            </div>
            <span class="history-verdict ${verdictCls}">${entry.prediction}</span>
            <button class="history-remove" title="Remove" data-url="${entry.url}">✕</button>`;

        // Click row to re-analyse
        item.addEventListener('click', (e) => {
            if (e.target.classList.contains('history-remove')) return;
            window.scrollTo({ top: 0, behavior: 'smooth' });
            setTimeout(() => analyseURL(entry.url), 300);
        });

        // Remove button
        item.querySelector('.history-remove').addEventListener('click', (e) => {
            e.stopPropagation();
            removeFromHistory(entry.url);
        });

        historyList.appendChild(item);
    });
}

clearHistoryBtn.addEventListener('click', () => {
    localStorage.removeItem(HISTORY_KEY);
    renderHistory();
    showToast('History cleared.', 'info');
});

function formatTimeAgo(timestamp) {
    const diff = Date.now() - timestamp;
    const mins  = Math.floor(diff / 60000);
    const hours = Math.floor(diff / 3600000);
    const days  = Math.floor(diff / 86400000);

    if (mins < 1)   return 'Just now';
    if (mins < 60)  return `${mins}m ago`;
    if (hours < 24) return `${hours}h ago`;
    return `${days}d ago`;
}

// Render history on page load
renderHistory();

// ─────────────────────────────────────────────────────────────────────────────
// User menu dropdown
// ─────────────────────────────────────────────────────────────────────────────
const userMenuBtn  = document.getElementById('userMenuBtn');
const userDropdown = document.getElementById('userDropdown');

if (userMenuBtn && userDropdown) {
    userMenuBtn.addEventListener('click', (e) => {
        e.stopPropagation();
        const open = userDropdown.classList.toggle('open');
        userMenuBtn.setAttribute('aria-expanded', open);
    });

    document.addEventListener('click', () => {
        userDropdown.classList.remove('open');
        userMenuBtn.setAttribute('aria-expanded', 'false');
    });

    userDropdown.addEventListener('click', e => e.stopPropagation());
}

// ─────────────────────────────────────────────────────────────────────────────
// Utility Helpers
// ─────────────────────────────────────────────────────────────────────────────
function setLoading(on) {
    if (on) {
        hideAll();
        loadingSection.style.display = 'block';
        analyseBtn.classList.add('loading');
        analyseBtn.querySelector('.btn-text').textContent = 'Analysing…';
        loadingSection.scrollIntoView({ behavior: 'smooth', block: 'center' });
    } else {
        loadingSection.style.display = 'none';
        analyseBtn.classList.remove('loading');
        analyseBtn.querySelector('.btn-text').textContent = 'Analyse URL';
    }
}

function showError(msg) {
    hideAll();
    errorText.textContent      = msg;
    errorSection.style.display = 'block';
    errorSection.scrollIntoView({ behavior: 'smooth', block: 'center' });
}

function hideAll() {
    loadingSection.style.display = 'none';
    errorSection.style.display   = 'none';
    resultSection.style.display  = 'none';
}

function insightIcon(type) {
    const icons = { danger: '🚨', warning: '⚠️', safe: '✅', info: 'ℹ️' };
    return icons[type] || 'ℹ️';
}

function featureIndicator(name, value) {
    const n = name.toLowerCase();

    if (n.includes('https') && value === 1)          return { cls: 'tag-safe',    label: 'Secure'    };
    if (n.includes('https') && value === 0)          return { cls: 'tag-danger',  label: 'Insecure'  };
    if (n.includes('ip address') && value === 1)     return { cls: 'tag-danger',  label: 'IP Found'  };
    if (n.includes('at symbol') && value === 1)      return { cls: 'tag-danger',  label: 'Suspicious'};
    if (n.includes('double slash') && value === 1)   return { cls: 'tag-danger',  label: 'Warning'   };
    if (n.includes('suspicious') && value === 1)     return { cls: 'tag-danger',  label: 'Flagged'   };
    if (n.includes('shortening') && value === 1)     return { cls: 'tag-danger',  label: 'Shortened' };
    if (n.includes('port') && value === 1)           return { cls: 'tag-danger',  label: 'Non-Std'   };
    if (n.includes('encoded') && value === 1)        return { cls: 'tag-danger',  label: 'Encoded'   };

    if (n.includes('url length') && value > 75)      return { cls: 'tag-danger',  label: 'Long'      };
    if (n.includes('subdomain') && value >= 3)       return { cls: 'tag-danger',  label: 'Many'      };
    if (n.includes('dot count') && value > 5)        return { cls: 'tag-danger',  label: 'High'      };
    if (n.includes('url depth') && value > 4)        return { cls: 'tag-danger',  label: 'Deep'      };

    if (value === 0)  return { cls: 'tag-safe',    label: 'None'    };
    if (value === 1)  return { cls: 'tag-neutral', label: 'Present' };
    return                   { cls: 'tag-neutral', label: String(value) };
}
