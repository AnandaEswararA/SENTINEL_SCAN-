import { renderReport } from '/lighthouse/bundle.esm.js';

const state = {
  strategy: 'mobile',
  activeSection: 'overview', // 'overview' | 'modules' | 'explorer' | 'compare' | 'performance' | 'history'
  activeUrl: '',
  reportCache: new Map(),
  isAnalyzing: false,
  abortController: null,
};

const els = {
  body: document.body,
  urlInput: document.getElementById('urlInput'),
  clearBtn: document.getElementById('clearBtn'),
  analyzeBtn: document.getElementById('analyzeBtn'),
  cancelBtn: document.getElementById('cancelBtn'),
  prewarmCheck: document.getElementById('prewarmCheck'),
  searchForm: document.getElementById('searchForm'),
  progressTrack: document.getElementById('progressTrack'),
  navStrip: document.getElementById('navStrip'),
  strategyGroup: document.getElementById('strategyGroup'),
  tabMobile: document.getElementById('tabMobile'),
  tabDesktop: document.getElementById('tabDesktop'),
  secTabOverview: document.getElementById('secTabOverview'),
  secTabThreatIntel: document.getElementById('secTabThreatIntel'),
  secTabFileScan: document.getElementById('secTabFileScan'),
  secTabModules: document.getElementById('secTabModules'),
  secTabExplorer: document.getElementById('secTabExplorer'),
  secTabCompare: document.getElementById('secTabCompare'),
  secTabPerformance: document.getElementById('secTabPerformance'),
  secTabHistory: document.getElementById('secTabHistory'),
  mainContainer: document.getElementById('mainContainer'),
  loadingCard: document.getElementById('loadingCard'),
  loadingTitle: document.getElementById('loadingTitle'),
  loadingSub: document.getElementById('loadingSub'),
  errorBanner: document.getElementById('errorBanner'),
  errorText: document.getElementById('errorText'),
  reportMeta: document.getElementById('reportMeta'),
  testedUrlLink: document.getElementById('testedUrlLink'),
  reportTimestamp: document.getElementById('reportTimestamp'),
  reportStorageBadge: document.getElementById('reportStorageBadge'),
  reportEngineBadge: document.getElementById('reportEngineBadge'),
  reportPrewarmBadge: document.getElementById('reportPrewarmBadge'),
  panelOverview: document.getElementById('panelOverview'),
  panelThreatIntel: document.getElementById('panelThreatIntel'),
  panelFileScan: document.getElementById('panelFileScan'),
  panelModules: document.getElementById('panelModules'),
  panelExplorer: document.getElementById('panelExplorer'),
  panelCompare: document.getElementById('panelCompare'),
  panelPerformance: document.getElementById('panelPerformance'),
  panelHistory: document.getElementById('panelHistory'),
  lighthouseMount: document.getElementById('lighthouseMount'),
  openFileScanBtn: document.getElementById('openFileScanBtn'),
  openExplorerBtn: document.getElementById('openExplorerBtn'),
  openCompareBtn: document.getElementById('openCompareBtn'),
  openHistoryBtn: document.getElementById('openHistoryBtn'),
  copyLinkBtn: document.getElementById('copyLinkBtn'),
  exportJsonBtn: document.getElementById('exportJsonBtn'),
  exportHtmlBtn: document.getElementById('exportHtmlBtn'),
  exportSecHtmlBtn: document.getElementById('exportSecHtmlBtn'),
  exportPdfBtn: document.getElementById('exportPdfBtn'),
  brandReset: document.getElementById('brandReset'),
  toast: document.getElementById('toast'),
};

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function normalizeUrl(raw) {
  const trimmed = String(raw || '').trim();
  if (!trimmed) return '';
  return /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
}

function showToast(msg) {
  els.toast.textContent = msg;
  els.toast.classList.remove('hidden');
  clearTimeout(showToast._timer);
  showToast._timer = setTimeout(() => els.toast.classList.add('hidden'), 2800);
}

function updateClearButton() {
  els.clearBtn.classList.toggle('hidden', !els.urlInput.value.length);
}

function syncQueryParams(url, strategy) {
  const next = new URL(window.location.href);
  if (url) {
    next.searchParams.set('url', url);
    next.searchParams.set('form_factor', strategy);
  } else {
    next.searchParams.delete('url');
    next.searchParams.delete('form_factor');
  }
  window.history.replaceState({}, '', next.toString());
}

function setStrategyUI(strategy) {
  state.strategy = strategy;
  els.tabMobile.classList.toggle('active', strategy === 'mobile');
  els.tabDesktop.classList.toggle('active', strategy === 'desktop');
}

function setSectionUI(section) {
  state.activeSection = section;
  const globalSections = new Set(['filescan', 'explorer', 'compare', 'history']);
  const hasCurrentPayload = Boolean(state.activeUrl && state.reportCache.has(`${state.activeUrl}::${state.strategy}`));

  const tabs = [
    [els.secTabOverview, 'overview', els.panelOverview],
    [els.secTabThreatIntel, 'threatintel', els.panelThreatIntel],
    [els.secTabFileScan, 'filescan', els.panelFileScan],
    [els.secTabModules, 'modules', els.panelModules],
    [els.secTabExplorer, 'explorer', els.panelExplorer],
    [els.secTabCompare, 'compare', els.panelCompare],
    [els.secTabPerformance, 'performance', els.panelPerformance],
    [els.secTabHistory, 'history', els.panelHistory],
  ];

  for (const [btn, key, panel] of tabs) {
    btn.classList.toggle('active', key === section);
    const shouldShow = key === section && (globalSections.has(key) || hasCurrentPayload);
    panel.classList.toggle('hidden', !shouldShow);
  }

  els.reportMeta.classList.toggle('hidden', globalSections.has(section) || !hasCurrentPayload);
  els.strategyGroup.classList.toggle('hidden', globalSections.has(section) || !state.activeUrl);
}

function setLoadingUI(isLoading, strategy) {
  state.isAnalyzing = isLoading;
  els.analyzeBtn.disabled = isLoading;
  els.analyzeBtn.textContent = isLoading ? 'Checking...' : 'Run Security Check';
  els.cancelBtn.classList.toggle('hidden', !isLoading);
  els.progressTrack.classList.toggle('hidden', !isLoading);
  els.loadingCard.classList.toggle('hidden', !isLoading);

  if (isLoading) {
    els.loadingTitle.textContent = `Checking Website Security & Speed (${strategy === 'desktop' ? 'Desktop' : 'Mobile'})`;
    els.loadingSub.textContent = 'Checking HTTPS safety, browser protections, cookie settings, common setup mistakes, and page speed...';
    els.errorBanner.classList.add('hidden');
    els.reportMeta.classList.add('hidden');
    [els.panelOverview, els.panelThreatIntel, els.panelFileScan, els.panelModules, els.panelExplorer, els.panelCompare, els.panelPerformance, els.panelHistory]
      .forEach((p) => p.classList.add('hidden'));
  }
}

function perfColor(score01) {
  if (score01 === null || score01 === undefined) return { stroke: '#94a3b8', textClass: '' };
  if (score01 >= 0.9) return { stroke: '#16a34a', textClass: 'c-good' };
  if (score01 >= 0.5) return { stroke: '#ea580c', textClass: 'c-warn' };
  return { stroke: '#dc2626', textClass: 'c-bad' };
}

function secColor(score) {
  if (score === null || score === undefined) return { stroke: '#94a3b8', textClass: '', badge: 'info', label: 'Unavailable' };
  if (score >= 85) return { stroke: '#16a34a', textClass: 'c-good', badge: 'good', label: 'Good' };
  if (score >= 60) return { stroke: '#d97706', textClass: 'c-needs', badge: 'needs-improvement', label: 'Needs improvement' };
  if (score >= 40) return { stroke: '#ea580c', textClass: 'c-warn', badge: 'warning', label: 'Warning' };
  return { stroke: '#dc2626', textClass: 'c-bad', badge: 'serious', label: 'Serious issue' };
}

function renderMiniGauge(label, score01) {
  const pct = typeof score01 === 'number' ? Math.round(score01 * 100) : null;
  const r = 26;
  const circ = 2 * Math.PI * r;
  const offset = pct !== null ? circ * (1 - pct / 100) : circ;
  const { stroke, textClass } = perfColor(score01);
  return `
    <div class="sp-mini-gauge">
      <div class="sp-gauge-circle">
        <svg viewBox="0 0 64 64">
          <circle class="sp-gauge-bg" cx="32" cy="32" r="${r}" />
          <circle class="sp-gauge-fg" cx="32" cy="32" r="${r}" stroke="${stroke}" stroke-dasharray="${circ}" stroke-dashoffset="${offset}" />
        </svg>
        <span class="sp-gauge-num ${textClass}">${pct !== null ? pct : '?'}</span>
      </div>
      <div class="sp-gauge-lbl">${escapeHtml(label)}</div>
    </div>
  `;
}

const PLAIN_HEADER_COPY = {
  'Content-Security-Policy': {
    purpose: 'Tells the browser which scripts, images, and styles are allowed to load, helping block attackers from running hidden harmful code (XSS).',
    missingRec: "Add a Content-Security-Policy header (for example: default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self') and avoid 'unsafe-inline' or 'unsafe-eval' so untrusted scripts cannot run.",
    weakRec: "Tighten your Content-Security-Policy by removing 'unsafe-inline', 'unsafe-eval', or wildcard (*) rules and using nonces or hashes instead.",
    goodRec: 'Looks good — keep Content-Security-Policy updated when you add new scripts or tools.',
  },
  'Strict-Transport-Security': {
    purpose: 'Tells browsers to always load your site over encrypted HTTPS instead of plain HTTP, protecting visitors from eavesdropping on public Wi-Fi.',
    missingRec: 'Make sure your site works over HTTPS first, then add Strict-Transport-Security: max-age=31536000; includeSubDomains so browsers remember to always use HTTPS.',
    weakRec: 'Increase Strict-Transport-Security max-age to at least 31536000 (1 year) and add includeSubDomains if all subdomains support HTTPS.',
    goodRec: 'HTTPS enforcement is configured well.',
  },
  'X-Content-Type-Options': {
    purpose: 'Stops browsers from guessing file types on their own, preventing uploaded files or text from accidentally running as code.',
    missingRec: 'Add X-Content-Type-Options: nosniff to your server responses so browsers strictly follow your file types.',
    weakRec: 'Set X-Content-Type-Options to the exact value "nosniff".',
    goodRec: 'File-type protection is active.',
  },
  'X-Frame-Options': {
    purpose: 'Stops other websites from embedding your pages inside a hidden frame, protecting visitors from trick-click scams (clickjacking).',
    missingRec: "Set X-Frame-Options: DENY (or SAMEORIGIN if your own site embeds it) or use CSP frame-ancestors 'self' so outside sites cannot frame your pages.",
    weakRec: 'Set X-Frame-Options to DENY or SAMEORIGIN (or use CSP frame-ancestors).',
    goodRec: 'Clickjacking protection is active.',
  },
  'Referrer-Policy': {
    purpose: 'Controls how much of your page address is shared when someone clicks a link to another website, keeping private URL details from leaking.',
    missingRec: 'Set Referrer-Policy: strict-origin-when-cross-origin (or no-referrer) so full page paths and query details are not sent to outside sites.',
    weakRec: 'Switch Referrer-Policy to strict-origin-when-cross-origin (or no-referrer) so full page URLs are not leaked.',
    goodRec: 'Link privacy setting looks good.',
  },
  'Permissions-Policy': {
    purpose: 'Limits whether your site or embedded frames can access sensitive device features like the camera, microphone, or location.',
    missingRec: 'Add Permissions-Policy: camera=(), microphone=(), geolocation=() to turn off device features your site does not use.',
    weakRec: 'Update Permissions-Policy to block any camera, microphone, or location access your site does not need.',
    goodRec: 'Device permission limits are set up.',
  },
};

function getPlainHeaderCopy(check) {
  const entry = PLAIN_HEADER_COPY[check.name];
  if (!entry) {
    return { purpose: check.purpose || '', recommendation: check.recommendation || '' };
  }
  const rec = check.status === 'good'
    ? entry.goodRec
    : (check.status === 'weak' ? (entry.weakRec || entry.missingRec) : entry.missingRec);
  return { purpose: entry.purpose, recommendation: rec };
}

const PLAIN_FINDING_COPY = {
  'ssl-no-https': {
    description: 'This page loads over unencrypted HTTP instead of HTTPS.',
    impact: 'Without HTTPS, anyone on the same Wi-Fi or network could see or change what visitors view or type.',
    recommendation: 'Turn on HTTPS with a trusted SSL certificate (such as Let\'s Encrypt) and send all visitors to https://.',
  },
  'ssl-cert-expired': {
    description: 'Your HTTPS security certificate has expired.',
    impact: 'Browsers will warn visitors that the site is unsafe and may block them from opening it.',
    recommendation: 'Renew your SSL certificate right away and turn on automatic renewal so it does not expire again.',
  },
  'ssl-hostname-mismatch': {
    description: 'The HTTPS certificate does not match this website\'s domain name.',
    impact: 'Visitors will see a browser security warning because the certificate was issued for a different domain.',
    recommendation: 'Install an SSL certificate that includes this exact domain (and the www version if used).',
  },
  'ssl-untrusted-cert': {
    description: 'Browsers do not recognize the issuer of this HTTPS certificate.',
    impact: 'Most visitors will see a full-screen security warning because the certificate is self-signed or missing chain files.',
    recommendation: 'Use a certificate from a trusted public provider (like Let\'s Encrypt) and include the full certificate chain.',
  },
  'ssl-legacy-tls': {
    description: 'Your server still supports outdated TLS 1.0 or 1.1 encryption.',
    impact: 'Older encryption versions have known weaknesses and are no longer considered safe by modern browsers.',
    recommendation: 'Turn off TLS 1.0 and 1.1 in your server settings and only allow TLS 1.2 and TLS 1.3.',
  },
  'hdr-missing-csp': {
    description: 'The Content-Security-Policy header is missing.',
    impact: 'Without Content-Security-Policy, browsers have fewer safeguards to stop unauthorized scripts from running if an attacker sneaks code onto your page.',
    recommendation: "Add a Content-Security-Policy header (for example: default-src 'self'; script-src 'self'; object-src 'none') to restrict where scripts and resources can load from.",
  },
  'hdr-weak-csp': {
    description: 'Your Content-Security-Policy allows overly broad script rules (such as unsafe-inline, unsafe-eval, or *).',
    impact: 'Permissive rules weaken protection against injected scripts.',
    recommendation: "Tighten Content-Security-Policy by moving inline scripts to external files or using nonces/hashes instead of 'unsafe-inline' and 'unsafe-eval'.",
  },
  'hdr-missing-hsts': {
    description: 'The Strict-Transport-Security (HSTS) header is missing.',
    impact: 'First-time or plain http:// visits could be intercepted before the browser switches to HTTPS.',
    recommendation: 'Add Strict-Transport-Security: max-age=31536000; includeSubDomains to your HTTPS responses.',
  },
  'hdr-weak-hsts': {
    description: 'The Strict-Transport-Security (HSTS) header expires too quickly.',
    impact: 'Browsers forget to force HTTPS sooner than recommended, leaving returning visitors less protected.',
    recommendation: 'Set Strict-Transport-Security max-age to at least 31536000 (1 year).',
  },
  'hdr-missing-xcto': {
    description: 'The X-Content-Type-Options: nosniff header is missing.',
    impact: 'Browsers might guess a file\'s type incorrectly and run a harmless uploaded file as code.',
    recommendation: 'Add X-Content-Type-Options: nosniff to all server responses.',
  },
  'hdr-weak-xcto': {
    description: 'The X-Content-Type-Options header has an unexpected value.',
    impact: 'Browsers only turn off file-type guessing when this header is set to exactly "nosniff".',
    recommendation: 'Set X-Content-Type-Options: nosniff.',
  },
  'hdr-missing-xfo': {
    description: 'Neither X-Frame-Options nor CSP frame-ancestors is set.',
    impact: 'Other websites could embed your page in an invisible frame to trick visitors into clicking buttons (clickjacking).',
    recommendation: "Add X-Frame-Options: DENY (or SAMEORIGIN) or set CSP frame-ancestors 'self'.",
  },
  'hdr-missing-referrer': {
    description: 'The Referrer-Policy header is missing.',
    impact: 'When visitors click links to other sites, parts of your page URL (like search terms or private paths) might be shared.',
    recommendation: 'Add Referrer-Policy: strict-origin-when-cross-origin (or no-referrer).',
  },
  'hdr-weak-referrer': {
    description: 'Your Referrer-Policy shares full page addresses with outside websites.',
    impact: 'Full URLs can accidentally leak search terms, user info, or private page paths to third parties.',
    recommendation: 'Switch Referrer-Policy to strict-origin-when-cross-origin (or no-referrer).',
  },
  'hdr-missing-permissions': {
    description: 'The Permissions-Policy header is missing.',
    impact: 'Embedded content is not explicitly blocked from requesting sensitive browser features like camera, microphone, or location.',
    recommendation: 'Add Permissions-Policy: camera=(), microphone=(), geolocation=() to disable unused device features.',
  },
  'misconfig-no-http-redirect': {
    description: 'Visiting the plain http:// version of your site does not automatically send people to https://.',
    impact: 'Visitors who type your address without https:// stay on an unencrypted connection.',
    recommendation: 'Set up a permanent redirect (301/308) from http:// to https://.',
  },
  'misconfig-mixed-content': {
    description: 'This HTTPS page loads some scripts, images, or files over unencrypted http://.',
    impact: 'Browsers may block those items or show security warnings because unencrypted files can be tampered with.',
    recommendation: 'Update all image, script, and stylesheet links on your page to use https://.',
  },
  'misconfig-server-disclosure': {
    description: 'Your server shares exact software names and version numbers in its response headers.',
    impact: 'Showing exact version numbers makes it easier for attackers to look up known bugs for that version.',
    recommendation: 'Hide detailed software and version numbers in your web server settings (for example, ServerTokens Prod or disabling X-Powered-By).',
  },
  'misconfig-directory-listing': {
    description: 'A folder on your server shows a public list of all files inside it.',
    impact: 'Visitors could browse and download internal or backup files you did not mean to share.',
    recommendation: 'Turn off automatic directory listing in your web server (Options -Indexes or autoindex off;).',
  },
  'misconfig-exposed-endpoint': {
    description: 'An internal file or status page (like /.git or /server-status) appears publicly reachable.',
    impact: 'Anyone on the internet could read internal project files, source code history, or server stats.',
    recommendation: 'Block public access to hidden folders and internal status URLs so they return 403 or 404.',
  },
  'misconfig-downgrade-redirect': {
    description: 'An HTTPS link redirects visitors back to an unencrypted http:// page.',
    impact: 'Dropping back to HTTP removes encryption mid-visit.',
    recommendation: 'Update your redirect rules so every step stays on https://.',
  },
};

function getPlainFindingCopy(f) {
  const id = String(f.id || '');
  const exact = PLAIN_FINDING_COPY[id];
  if (exact) return exact;
  if (id.startsWith('cookie-no-secure-')) {
    return {
      description: 'This cookie was sent without the Secure flag.',
      impact: 'If any unencrypted HTTP request happens, the browser could send this cookie without encryption.',
      recommendation: 'Add the Secure flag to this cookie so it is only sent over HTTPS.',
    };
  }
  if (id.startsWith('cookie-no-httponly-')) {
    return {
      description: 'JavaScript running on the page can read this cookie.',
      impact: 'If an attacker ever injects script code onto the site, they could read cookies that lack HttpOnly.',
      recommendation: 'Add HttpOnly to this cookie unless your frontend JavaScript specifically needs to read it.',
    };
  }
  if (id.startsWith('cookie-no-samesite-')) {
    return {
      description: 'This cookie does not set a SameSite rule.',
      impact: 'Setting SameSite=Lax or SameSite=Strict helps prevent outside websites from tricking a logged-in user\'s browser into making unwanted requests (CSRF).',
      recommendation: 'Add SameSite=Lax (or SameSite=Strict for sensitive account actions) to this cookie.',
    };
  }
  if (id.startsWith('cookie-samesite-none-insecure-')) {
    return {
      description: 'This cookie uses SameSite=None without the Secure flag.',
      impact: 'Modern browsers block SameSite=None cookies unless Secure is also set.',
      recommendation: 'Add the Secure flag to this cookie, or switch it to SameSite=Lax.',
    };
  }
  return {
    description: f.description,
    impact: f.potentialImpact || f.whyItMatters,
    recommendation: f.recommendation,
  };
}

function renderFindingsList(findings = []) {
  if (!findings || findings.length === 0) {
    return `<p style="font-size:13px;color:var(--st-good-text);">No setup issues found in the checks we ran.</p>`;
  }

  return `
    <div class="sp-findings-list">
      ${findings.map((f) => {
        const plain = getPlainFindingCopy(f);
        return `
        <details class="sp-finding-item">
          <summary>
            <div class="sp-finding-summary-left">
              <span class="sp-badge ${escapeHtml(f.severity)}">${escapeHtml(f.severity)}</span>
              <span class="sp-meta-pill">${escapeHtml(f.category || 'Security')}</span>
              <span class="sp-finding-title">${escapeHtml(f.title)}</span>
            </div>
            <span class="sp-finding-impact">${f.scoreImpact ? `${f.scoreImpact} pts` : '0 pts'} &#9662;</span>
          </summary>
          <div class="sp-finding-body">
            <div><strong>What We Found:</strong> ${escapeHtml(plain.description)}</div>
            <div><strong>Proof / Details:</strong> <span class="sp-mono">${escapeHtml(f.evidence || f.technicalDetails || 'N/A')}</span></div>
            <div><strong>Why It Matters:</strong> ${escapeHtml(plain.impact)}</div>
            <div><strong>How to Fix It:</strong> ${escapeHtml(plain.recommendation)}</div>
            ${(f.insecureExample || f.secureExample) ? `
              <div class="sp-code-compare">
                <div class="sp-code-box bad"><strong style="color:var(--st-bad-text);display:block;margin-bottom:4px;">Current / Risky Setup</strong>${escapeHtml(f.insecureExample || '')}</div>
                <div class="sp-code-box good"><strong style="color:var(--st-good-text);display:block;margin-bottom:4px;">Recommended Safe Setup</strong>${escapeHtml(f.secureExample || '')}</div>
              </div>
            ` : ''}
            ${Array.isArray(f.verificationSteps) && f.verificationSteps.length ? `
              <div><strong>How to Verify:</strong> ${f.verificationSteps.map((s) => escapeHtml(s)).join(' ')}</div>
            ` : ''}
          </div>
        </details>
      `;
      }).join('')}
    </div>
  `;
}

function vtBadgeClass(threatStatus) {
  if (threatStatus === 'Malicious') return 'Critical';
  if (threatStatus === 'Suspicious') return 'warning';
  if (threatStatus === 'No detections') return 'good';
  return 'info';
}

function renderOverviewPanel(payload) {
  const { lhr, security, threatIntel, combinedRisk } = payload;
  const sec = security && !security.error ? security : null;
  const secStyle = secColor(sec ? sec.score : null);
  const r = 42;
  const circ = 2 * Math.PI * r;
  const secOffset = sec ? circ * (1 - sec.score / 100) : circ;

  const cats = lhr?.categories || {};
  const audits = lhr?.audits || {};
  const cwvItems = [
    ['FCP', audits['first-contentful-paint']?.displayValue],
    ['LCP', audits['largest-contentful-paint']?.displayValue],
    ['TBT', audits['total-blocking-time']?.displayValue],
    ['CLS', audits['cumulative-layout-shift']?.displayValue],
    ['Speed Index', audits['speed-index']?.displayValue],
    ['TTI', audits['interactive']?.displayValue],
  ];

  const c = sec?.severityCounts || {};
  const sslStatus = sec?.ssl?.status || 'Unavailable';
  const hdrGood = sec?.headers?.summary?.good ?? 0;
  const hdrTotal = sec?.headers?.summary?.total ?? 6;
  const ckCount = sec?.cookies?.totalCookies ?? 0;
  const ckFlagged = sec?.cookies?.insecureCount ?? 0;
  const misconfigCount = sec?.misconfigurations?.findings?.length ?? 0;

  const vt = threatIntel || { threatStatus: 'Unknown', score: null, disclaimer: '' };
  const cr = combinedRisk || null;
  const perfPct = typeof cats.performance?.score === 'number' ? Math.round(cats.performance.score * 100) : null;

  els.panelOverview.innerHTML = `
    <!-- Combined Risk Summary (3 Separate Scores) -->
    <div class="sp-card">
      <div class="sp-card-header">
        <h2 class="sp-card-title">Overall Safety &amp; Speed Summary</h2>
        ${cr ? `<span class="sp-badge ${escapeHtml(cr.overallTier)}">${escapeHtml(cr.overallRiskLevel)}</span>` : ''}
      </div>
      <div class="sp-card-body">
        <div class="sp-combined-grid">
          <div class="sp-combined-card">
            <div class="sp-combined-label">1. Website Security Setup</div>
            <div class="sp-combined-val ${secStyle.textClass}">${sec ? `${sec.score} / 100` : 'N/A'}</div>
            <div style="font-size:12px;color:var(--sp-text-muted);margin-top:4px;">HTTPS, browser protections, cookies &amp; setup checks</div>
          </div>
          <div class="sp-combined-card">
            <div class="sp-combined-label">2. Known Threat Check (${vt.mode === 'local-files' ? 'Local Lists' : 'Threat Intel'})</div>
            <div class="sp-combined-val">
              <span class="sp-badge ${vtBadgeClass(vt.threatStatus)}" style="font-size:13px;">${escapeHtml(vt.threatStatus || 'Unknown')}</span>
              ${vt.score != null ? `<span style="font-size:16px;margin-left:6px;">${vt.score}/100</span>` : ''}
            </div>
            <div style="font-size:12px;color:var(--sp-text-muted);margin-top:4px;">
              ${vt.detectionRatio ? `Checks: ${escapeHtml(vt.detectionRatio)} flagged` : escapeHtml(vt.statusExplanation || 'Local safety check')}
              &middot; <button type="button" class="sp-btn-link" style="padding:0;font-size:12px;color:var(--sp-accent);" id="jumpVtBtn">Open Threat Details &rarr;</button>
            </div>
          </div>
          <div class="sp-combined-card">
            <div class="sp-combined-label">3. Website Speed (Google Lighthouse)</div>
            <div class="sp-combined-val ${perfColor(cats.performance?.score).textClass}">${perfPct !== null ? `${perfPct} / 100` : 'N/A'}</div>
            <div style="font-size:12px;color:var(--sp-text-muted);margin-top:4px;">Page speed score (tracked separately from security)</div>
          </div>
        </div>
        ${cr ? `<div class="sp-disclaimer" style="margin-top:0;">Security Setup (0&ndash;100), Known Threat Check, and Website Speed (0&ndash;100) are scored separately and never mixed together. Overall risk rises if a threat is flagged or your security setup score drops.</div>` : ''}
      </div>
    </div>

    <div class="sp-sec-top-grid">
      <div class="sp-card" style="margin-bottom:0;">
        <div class="sp-card-header">
          <h2 class="sp-card-title">Website Security Overview</h2>
          <button type="button" class="sp-btn-link outlined" id="jumpModulesBtn">Inspect Details &rarr;</button>
        </div>
        <div class="sp-card-body">
          ${sec ? `
            <div class="sp-sec-hero">
              <div class="sp-sec-big-gauge">
                <svg viewBox="0 0 102 102">
                  <circle class="sp-gauge-bg" cx="51" cy="51" r="${r}" />
                  <circle class="sp-gauge-fg" cx="51" cy="51" r="${r}" stroke="${secStyle.stroke}" stroke-dasharray="${circ}" stroke-dashoffset="${secOffset}" />
                </svg>
                <span class="sp-sec-big-num ${secStyle.textClass}">${sec.score}</span>
              </div>
              <div style="flex:1;min-width:180px;">
                <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
                  <strong style="font-size:17px;">Security Setup Score</strong>
                  <span class="sp-badge ${secStyle.badge}">${escapeHtml(sec.rating)}</span>
                </div>
                <p style="font-size:12.5px;color:var(--sp-text-muted);margin-top:6px;">
                  Based on public site settings (-${sec.totalDeduction} pts across ${sec.findings.length} item(s)).
                </p>
              </div>
            </div>

            <div class="sp-severity-strip">
              <div class="sp-sev-box"><div class="sp-sev-num c-bad">${c.Critical || 0}</div><div class="sp-sev-lbl">Critical</div></div>
              <div class="sp-sev-box"><div class="sp-sev-num c-warn">${c.High || 0}</div><div class="sp-sev-lbl">High</div></div>
              <div class="sp-sev-box"><div class="sp-sev-num c-needs">${c.Medium || 0}</div><div class="sp-sev-lbl">Medium</div></div>
              <div class="sp-sev-box"><div class="sp-sev-num c-info">${c.Low || 0}</div><div class="sp-sev-lbl">Low</div></div>
              <div class="sp-sev-box"><div class="sp-sev-num">${c.Informational || 0}</div><div class="sp-sev-lbl">Info</div></div>
            </div>
            <div class="sp-disclaimer">${sec.disclaimer === 'Retrieved from saved scan record.' ? 'Loaded from a saved scan in your history.' : 'This score only checks public website settings like HTTPS, browser protections, and cookies. A high score is great, but it cannot guarantee your site code has zero bugs.'}</div>
          ` : `<p class="c-bad">Security check failed: ${escapeHtml(security?.error || 'Unavailable')}</p>`}
        </div>
      </div>

      <div class="sp-card" style="margin-bottom:0;">
        <div class="sp-card-header">
          <h2 class="sp-card-title">Quick Security Summary</h2>
          <span class="sp-meta-pill">HTTP ${sec?.httpStatus ?? 'N/A'}</span>
        </div>
        <div class="sp-card-body">
          <div class="sp-status-grid">
            <div class="sp-status-box">
              <div class="sp-status-box-label">HTTPS Certificate</div>
              <div class="sp-status-box-val ${sec?.ssl?.certificateValid ? 'c-good' : 'c-bad'}">${escapeHtml(sslStatus)}</div>
            </div>
            <div class="sp-status-box">
              <div class="sp-status-box-label">Browser Protections</div>
              <div class="sp-status-box-val">${hdrGood} / ${hdrTotal} set up well</div>
            </div>
            <div class="sp-status-box">
              <div class="sp-status-box-label">Cookie Safety</div>
              <div class="sp-status-box-val">${ckCount === 0 ? 'No cookies used' : `${ckCount} total (${ckFlagged} need fixes)`}</div>
            </div>
            <div class="sp-status-box">
              <div class="sp-status-box-label">Setup Mistakes</div>
              <div class="sp-status-box-val ${misconfigCount === 0 ? 'c-good' : 'c-warn'}">${misconfigCount} found</div>
            </div>
          </div>
          <div class="sp-disclaimer">
            Auto-Redirect to HTTPS: <strong>${sec?.ssl?.httpRedirectsToHttps === true ? 'Yes' : sec?.ssl?.httpRedirectsToHttps === false ? 'No' : 'N/A'}</strong> &middot;
            security.txt: <strong>${sec?.misconfigurations?.securityTxtPresent ? 'Present' : 'Not found'}</strong>
          </div>
        </div>
      </div>
    </div>

    ${sec ? `
      <div class="sp-card">
        <div class="sp-card-header">
          <h2 class="sp-card-title">Issues Found &amp; How to Fix Them (${sec.findings.length})</h2>
          <span class="sp-meta-pill">Click any item to see details and copy-paste fixes</span>
        </div>
        <div class="sp-card-body">
          ${renderFindingsList(sec.findings)}
        </div>
      </div>
    ` : ''}

    <!-- Separate Supporting Performance Section -->
    <div class="sp-card">
      <div class="sp-card-header">
        <h2 class="sp-card-title">Page Speed &amp; Quality Overview (Google Lighthouse)</h2>
        <button type="button" class="sp-btn-link outlined" id="jumpPerfBtn">Open Full Speed Report &rarr;</button>
      </div>
      <div class="sp-card-body">
        <div class="sp-score-row">
          ${renderMiniGauge('Performance', cats.performance?.score)}
          ${renderMiniGauge('Accessibility', cats.accessibility?.score)}
          ${renderMiniGauge('Best Practices', cats['best-practices']?.score)}
          ${renderMiniGauge('SEO', cats.seo?.score)}
        </div>
        <div class="sp-cwv-mini-grid">
          ${cwvItems.map(([k, v]) => `
            <div class="sp-cwv-mini">
              <div class="sp-cwv-mini-k">${escapeHtml(k)}</div>
              <div class="sp-cwv-mini-v">${escapeHtml(v || 'N/A')}</div>
            </div>
          `).join('')}
        </div>
      </div>
    </div>
  `;

  document.getElementById('jumpVtBtn')?.addEventListener('click', () => setSectionUI('threatintel'));
  document.getElementById('jumpModulesBtn')?.addEventListener('click', () => setSectionUI('modules'));
  document.getElementById('jumpPerfBtn')?.addEventListener('click', () => setSectionUI('performance'));
}

function renderThreatIntelPanel(payload) {
  const ti = payload.threatIntel;
  const targetUrl = payload.finalUrl || state.activeUrl;

  if (!ti) {
    els.panelThreatIntel.innerHTML = `<div class="sp-card"><div class="sp-card-body">Threat intelligence data not loaded yet.</div></div>`;
    return;
  }

  const badgeCls = vtBadgeClass(ti.threatStatus);
  const stats = ti.stats || {};
  const rep = ti.reputation != null ? ti.reputation : 'N/A';
  const threats = ti.threatClassifications || [];
  const engines = ti.engineResults || [];
  const matched = ti.matchedRules || [];
  const feeds = ti.feedMetadata || {};

  els.panelThreatIntel.innerHTML = `
    <div class="sp-card">
      <div class="sp-card-header">
        <div>
          <h2 class="sp-card-title">Known Threat Check &ndash; Local Safety Lists (Offline)</h2>
          <span style="font-size:12px;color:var(--sp-text-muted);">Checked offline against local safety lists in <code>data/threat-intel/</code> &mdash; separate from your website settings score</span>
        </div>
        <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
          <span class="sp-badge ${badgeCls}">${escapeHtml(ti.threatStatus || 'Unknown')}</span>
          <button type="button" class="sp-btn-link outlined" id="tiRefreshBtn">Re-check Local Lists</button>
        </div>
      </div>
      <div class="sp-card-body">
        <p style="font-size:13.5px;margin-bottom:14px;">
          <strong>What This Means:</strong> ${escapeHtml(ti.statusExplanation || '')}
        </p>

        <div class="sp-kv-grid">
          <div class="sp-kv-item"><div class="sp-kv-label">Detection Ratio</div><div class="sp-kv-value sp-mono">${escapeHtml(ti.detectionRatio || '0 / 0')}</div></div>
          <div class="sp-kv-item"><div class="sp-kv-label">Threat Check Score</div><div class="sp-kv-value sp-mono">${ti.score != null ? `${ti.score} / 100` : 'Unknown'}</div></div>
          <div class="sp-kv-item"><div class="sp-kv-label">Local Reputation</div><div class="sp-kv-value sp-mono">${escapeHtml(String(rep))}</div></div>
          <div class="sp-kv-item"><div class="sp-kv-label">Known Safe Site</div><div class="sp-kv-value">${ti.isTrustedBaseline ? 'Yes (Trusted Reference)' : 'No'}</div></div>
          <div class="sp-kv-item"><div class="sp-kv-label">Active Safety Rules</div><div class="sp-kv-value">${feeds.maliciousDomainsCount || 0} blocked &middot; ${feeds.customDomainsCount || 0} custom &middot; ${feeds.patternRulesCount || 0} pattern rules</div></div>
          <div class="sp-kv-item"><div class="sp-kv-label">Last Checked</div><div class="sp-kv-value">${ti.lastAnalysisDate ? escapeHtml(new Date(ti.lastAnalysisDate).toLocaleString()) : 'N/A'}</div></div>
        </div>

        <div class="sp-vt-stats">
          <div class="sp-sev-box"><div class="sp-sev-num c-bad">${stats.malicious ?? 0}</div><div class="sp-sev-lbl">Malicious Rules</div></div>
          <div class="sp-sev-box"><div class="sp-sev-num c-warn">${stats.suspicious ?? 0}</div><div class="sp-sev-lbl">Suspicious Rules</div></div>
          <div class="sp-sev-box"><div class="sp-sev-num c-good">${stats.harmless ?? 0}</div><div class="sp-sev-lbl">Clean Checks</div></div>
          <div class="sp-sev-box"><div class="sp-sev-num">${stats.undetected ?? 0}</div><div class="sp-sev-lbl">Unlisted</div></div>
        </div>

        ${threats.length ? `<div class="sp-disclaimer" style="margin-top:0;margin-bottom:14px;"><strong>Threat Classifications:</strong> ${escapeHtml(threats.join(', '))}</div>` : ''}

        <h3 style="font-size:14px;margin:14px 0 8px;">Local Engine &amp; Feed Breakdown</h3>
        <div class="sp-table-wrap">
          <table class="sp-table">
            <thead><tr><th>Local Threat Engine / File</th><th>Verdict</th></tr></thead>
            <tbody>
              ${engines.map((e) => `
                <tr>
                  <td><strong>${escapeHtml(e.engine)}</strong></td>
                  <td><span class="sp-badge ${e.verdict === 'Malicious' ? 'Critical' : e.verdict === 'Suspicious' ? 'warning' : e.verdict === 'Harmless' || e.verdict === 'Trusted Reference' ? 'good' : 'info'}">${escapeHtml(e.verdict)}</span></td>
                </tr>
              `).join('')}
            </tbody>
          </table>
        </div>

        ${matched.length ? `
          <h3 style="font-size:14px;margin:16px 0 8px;">Matched Threat Indicators (${matched.length})</h3>
          <div class="sp-findings-list">
            ${matched.map((m) => `
              <div class="sp-finding-item" style="padding:12px 14px;">
                <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:6px;">
                  <span class="sp-badge ${m.severity === 'Malicious' ? 'Critical' : 'warning'}">${escapeHtml(m.severity)}</span>
                  <strong>${escapeHtml(m.classification)}</strong>
                  <span class="sp-meta-pill">${escapeHtml(m.engine)}</span>
                </div>
                <div style="font-size:13px;"><strong>Evidence:</strong> <span class="sp-mono">${escapeHtml(m.evidence)}</span></div>
                <div style="font-size:12.5px;color:var(--sp-text-muted);margin-top:4px;">${escapeHtml(m.description)}</div>
              </div>
            `).join('')}
          </div>
        ` : ''}

        <div class="sp-disclaimer">This check compares the website address against local lists of known dangerous domains and suspicious link patterns. A clean result means no known match was found &mdash; it does not guarantee a site is completely safe.</div>
      </div>
    </div>

    <!-- Custom Local Blocklist Manager (custom-blocklist.json) -->
    <div class="sp-card">
      <div class="sp-card-header">
        <h2 class="sp-card-title">Manage Custom Blocked Domains (<code>data/threat-intel/custom-blocklist.json</code>)</h2>
        <span class="sp-meta-pill" id="customFeedCountPill">Loading...</span>
      </div>
      <div class="sp-card-body">
        <div class="sp-filter-bar">
          <input type="text" class="sp-input" id="customIocDomain" placeholder="Domain (e.g., bad-test.example)" />
          <select class="sp-select" id="customIocSeverity">
            <option value="Malicious">Malicious</option>
            <option value="Suspicious">Suspicious</option>
          </select>
          <input type="text" class="sp-input" id="customIocClass" placeholder="Reason (e.g., Phishing Test)" />
          <button type="button" class="sp-primary-btn" style="height:38px;" id="addCustomIocBtn">Add to Blocklist</button>
        </div>
        <div id="customIocList" style="font-size:13px;color:var(--sp-text-muted);">Loading custom blocked domains...</div>
      </div>
    </div>
  `;

  document.getElementById('tiRefreshBtn')?.addEventListener('click', async () => {
    const res = await fetch(`/api/threat-intel?url=${encodeURIComponent(targetUrl)}&refresh=1`);
    const data = await res.json();
    if (res.ok && data.threatIntel) {
      payload.threatIntel = data.threatIntel;
      renderAllReportSections(payload);
      setSectionUI('threatintel');
      showToast('Re-evaluated against local threat feeds');
    }
  });

  const loadCustomList = async () => {
    const fRes = await fetch('/api/threat-intel/feeds');
    const fData = await fRes.json();
    const custom = fData.feeds?.customDomains || [];
    const pill = document.getElementById('customFeedCountPill');
    const listEl = document.getElementById('customIocList');
    if (pill) pill.textContent = `${custom.length} Custom Entry(s)`;
    if (!listEl) return;

    if (custom.length === 0) {
      listEl.innerHTML = 'No custom domains added yet. Built-in test domains include <code>malware.testing.google.test</code> and <code>evil-phishing-test.example</code>.';
      return;
    }

    listEl.innerHTML = `
      <div class="sp-table-wrap">
        <table class="sp-table">
          <thead><tr><th>Domain</th><th>Severity</th><th>Classification</th><th>Action</th></tr></thead>
          <tbody>
            ${custom.map((d) => `
              <tr>
                <td class="sp-mono"><strong>${escapeHtml(d.domain)}</strong></td>
                <td><span class="sp-badge ${d.severity === 'Malicious' ? 'Critical' : 'warning'}">${escapeHtml(d.severity)}</span></td>
                <td>${escapeHtml(d.classification)}</td>
                <td><button type="button" class="sp-btn-link custom-ioc-del" data-domain="${escapeHtml(d.domain)}" style="color:var(--st-bad-text);">Remove</button></td>
              </tr>
            `).join('')}
          </tbody>
        </table>
      </div>
    `;

    listEl.querySelectorAll('.custom-ioc-del').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const dom = btn.getAttribute('data-domain');
        await fetch(`/api/threat-intel/indicators/${encodeURIComponent(dom)}`, { method: 'DELETE' });
        showToast(`Removed ${dom} from custom-blocklist.json`);
        loadCustomList();
      });
    });
  };

  document.getElementById('addCustomIocBtn')?.addEventListener('click', async () => {
    const domain = document.getElementById('customIocDomain')?.value.trim();
    const severity = document.getElementById('customIocSeverity')?.value;
    const classification = document.getElementById('customIocClass')?.value.trim() || 'Analyst Blocklist Indicator';
    if (!domain) return showToast('Enter a domain to add');

    const res = await fetch('/api/threat-intel/indicators', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ domain, severity, classification }),
    });
    const data = await res.json();
    if (!res.ok) return showToast(data.error || 'Failed to add indicator');
    document.getElementById('customIocDomain').value = '';
    showToast(`Added ${domain} to custom-blocklist.json`);
    loadCustomList();
  });

  loadCustomList();
}

function renderModulesPanel(payload) {
  const sec = payload.security;
  if (!sec || sec.error) {
    els.panelModules.innerHTML = `<div class="sp-card"><div class="sp-card-body c-bad">Security modules unavailable.</div></div>`;
    return;
  }

  const ssl = sec.ssl || {};
  const cert = ssl.certificate || {};
  const headers = sec.headers || { checks: [] };
  const cookies = sec.cookies || { cookies: [] };
  const tech = sec.technologies || {};
  const mis = sec.misconfigurations || {};

  const renderTechGroup = (title, items = []) => `
    <div class="sp-tech-group">
      <h4>${escapeHtml(title)}</h4>
      ${items.length
        ? items.map((i) => `<span class="sp-tech-pill" title="${escapeHtml(i.evidence || '')}">${escapeHtml(i.name)}${i.version ? `/${escapeHtml(i.version)}` : ''}</span>`).join('')
        : '<span style="font-size:12px;color:var(--sp-text-muted);">None observed</span>'}
    </div>
  `;

  els.panelModules.innerHTML = `
    <div class="sp-card">
      <div class="sp-card-header">
        <h2 class="sp-card-title">HTTPS &amp; Security Certificate Check (SSL / TLS)</h2>
        <span class="sp-badge ${ssl.certificateValid ? 'good' : 'serious'}">${escapeHtml(ssl.status || 'Unknown')}</span>
      </div>
      <div class="sp-card-body">
        <div class="sp-kv-grid">
          <div class="sp-kv-item"><div class="sp-kv-label">HTTPS Enabled</div><div class="sp-kv-value">${ssl.httpsEnabled ? 'Enabled' : 'Disabled'}</div></div>
          <div class="sp-kv-item"><div class="sp-kv-label">Trusted Certificate</div><div class="sp-kv-value">${ssl.certificateValid ? 'Valid &amp; Trusted' : escapeHtml(ssl.authorizationError || 'Invalid')}</div></div>
          <div class="sp-kv-item"><div class="sp-kv-label">Matches Domain Name</div><div class="sp-kv-value">${ssl.hostnameMatched ? 'Matched' : 'Mismatch / N/A'}</div></div>
          <div class="sp-kv-item"><div class="sp-kv-label">Issued By</div><div class="sp-kv-value">${escapeHtml(cert.issuer || 'N/A')}</div></div>
          <div class="sp-kv-item"><div class="sp-kv-label">Expiration Date</div><div class="sp-kv-value">${escapeHtml(cert.validTo || 'N/A')}${cert.daysRemaining != null ? ` (${cert.daysRemaining}d left)` : ''}</div></div>
          <div class="sp-kv-item"><div class="sp-kv-label">Encryption Method</div><div class="sp-kv-value sp-mono">${escapeHtml(ssl.protocolVersion || 'N/A')} ${ssl.cipher ? `/ ${escapeHtml(ssl.cipher)}` : ''}</div></div>
          <div class="sp-kv-item"><div class="sp-kv-label">Auto-Redirect to HTTPS</div><div class="sp-kv-value">${ssl.httpRedirectsToHttps === true ? 'Redirects to HTTPS' : ssl.httpRedirectsToHttps === false ? 'No Redirect' : 'N/A'}</div></div>
          <div class="sp-kv-item"><div class="sp-kv-label">Covered Domains</div><div class="sp-kv-value sp-mono">${escapeHtml(cert.subjectAltNames || 'N/A')}</div></div>
        </div>
      </div>
    </div>

    <div class="sp-card">
      <div class="sp-card-header">
        <h2 class="sp-card-title">Browser Security Protections (HTTP Headers)</h2>
        <span class="sp-meta-pill">${headers.summary?.good ?? 0} Good &middot; ${headers.summary?.weak ?? 0} Weak &middot; ${headers.summary?.missing ?? 0} Missing</span>
      </div>
      <div class="sp-card-body">
        <div class="sp-table-wrap">
          <table class="sp-table">
            <thead>
              <tr><th>Header</th><th>Status</th><th>Severity</th><th>Observed Value / Purpose</th><th>Recommended Configuration</th></tr>
            </thead>
            <tbody>
              ${(headers.checks || []).map((c) => {
                const plainHdr = getPlainHeaderCopy(c);
                return `
                <tr>
                  <td class="sp-mono"><strong>${escapeHtml(c.name)}</strong></td>
                  <td><span class="sp-badge ${c.status === 'good' ? 'good' : c.status === 'weak' ? 'warning' : 'needs-improvement'}">${escapeHtml(c.status)}</span></td>
                  <td><span class="sp-badge ${escapeHtml(c.severity)}">${escapeHtml(c.severity)}</span></td>
                  <td>
                    ${c.value ? `<div class="sp-mono" style="margin-bottom:4px;word-break:break-all;">${escapeHtml(c.value)}</div>` : ''}
                    <div style="font-size:12px;color:var(--sp-text-muted);">${escapeHtml(plainHdr.purpose)}</div>
                  </td>
                  <td style="font-size:12px;">${escapeHtml(plainHdr.recommendation)}</td>
                </tr>
              `;
              }).join('')}
            </tbody>
          </table>
        </div>
        <div class="sp-disclaimer">Missing browser protections are opportunities to add extra safety layers &mdash; they do not automatically mean your site has been hacked.</div>
      </div>
    </div>

    <div class="sp-card">
      <div class="sp-card-header">
        <h2 class="sp-card-title">Cookie Safety Check (Secret Values Hidden)</h2>
        <span class="sp-meta-pill">${cookies.totalCookies || 0} Cookie(s)</span>
      </div>
      <div class="sp-card-body">
        ${(cookies.cookies || []).length === 0 ? '<p style="font-size:13px;color:var(--sp-text-muted);">This page did not set any cookies.</p>' : `
          <div class="sp-table-wrap">
            <table class="sp-table">
              <thead><tr><th>Cookie Name</th><th>Expiration</th><th>Secure</th><th>HttpOnly</th><th>SameSite</th><th>Issues</th></tr></thead>
              <tbody>
                ${cookies.cookies.map((ck) => `
                  <tr>
                    <td class="sp-mono"><strong>${escapeHtml(ck.name)}</strong></td>
                    <td>${escapeHtml(ck.expiration)}</td>
                    <td><span class="sp-badge ${ck.secure ? 'good' : 'warning'}">${ck.secure ? 'Yes' : 'No'}</span></td>
                    <td><span class="sp-badge ${ck.httpOnly ? 'good' : 'needs-improvement'}">${ck.httpOnly ? 'Yes' : 'No'}</span></td>
                    <td class="sp-mono">${escapeHtml(ck.sameSite)}</td>
                    <td>${ck.issues.length ? ck.issues.map((i) => `<span class="sp-badge Medium" style="margin:2px;">${escapeHtml(i)}</span>`).join('') : '<span class="sp-badge good">OK</span>'}</td>
                  </tr>
                `).join('')}
              </tbody>
            </table>
          </div>
        `}
        <div class="sp-disclaimer">We only check cookie safety flags (like Secure and HttpOnly). Your actual cookie values are discarded and never saved or shown.</div>
      </div>
    </div>

    <div class="sp-card">
      <div class="sp-card-header">
        <h2 class="sp-card-title">Detected Website Tools &amp; Common Setup Checks</h2>
      </div>
      <div class="sp-card-body">
        <div class="sp-tech-grid" style="margin-bottom:14px;">
          ${renderTechGroup('Web Server', tech.webServer)}
          ${renderTechGroup('Frameworks', tech.frameworks)}
          ${renderTechGroup('Languages', tech.languages)}
          ${renderTechGroup('CDN', tech.cdn)}
          ${renderTechGroup('Platforms', tech.platforms)}
        </div>
        <div class="sp-kv-grid">
          <div class="sp-kv-item"><div class="sp-kv-label">Public Folder Listing</div><div class="sp-kv-value">${mis.directoryListing ? 'Exposed' : 'Not Detected'}</div></div>
          <div class="sp-kv-item"><div class="sp-kv-label">Unencrypted Links on HTTPS (Active / Passive)</div><div class="sp-kv-value">${mis.mixedContent?.active?.length || 0} / ${mis.mixedContent?.passive?.length || 0}</div></div>
          <div class="sp-kv-item"><div class="sp-kv-label">security.txt</div><div class="sp-kv-value">${mis.securityTxtPresent ? 'Present' : 'Not Found'}</div></div>
          <div class="sp-kv-item"><div class="sp-kv-label">Redirects Followed</div><div class="sp-kv-value">${sec.redirectChain?.length || 0}</div></div>
        </div>
        <div class="sp-disclaimer">These tools are spotted from public clues in your page and server replies, so they may not reflect all software running on your server.</div>
      </div>
    </div>
  `;
}

async function loadExplorerPanel() {
  els.body.classList.add('has-view');
  els.navStrip.classList.remove('hidden');
  els.mainContainer.classList.remove('hidden');
  setSectionUI('explorer');

  els.panelExplorer.innerHTML = `
    <div class="sp-card">
      <div class="sp-card-header">
        <h2 class="sp-card-title">Security Findings Explorer</h2>
        <span class="sp-meta-pill" id="explorerCountPill">Loading...</span>
      </div>
      <div class="sp-card-body">
        <div class="sp-filter-bar">
          <select class="sp-select" id="expSeverity">
            <option value="">All Severities</option>
            <option value="Critical">Critical</option>
            <option value="High">High</option>
            <option value="Medium">Medium</option>
            <option value="Low">Low</option>
            <option value="Informational">Informational</option>
          </select>
          <select class="sp-select" id="expCategory">
            <option value="">All Categories</option>
            <option value="SSL/TLS">SSL/TLS</option>
            <option value="HTTP Headers">HTTP Headers</option>
            <option value="Cookie Security">Cookie Security</option>
            <option value="Misconfiguration">Misconfiguration</option>
            <option value="Technology Disclosure">Technology Disclosure</option>
          </select>
          <input type="text" class="sp-input" id="expWebsite" placeholder="Filter by website URL..." />
          <input type="date" class="sp-input" id="expDate" />
          <select class="sp-select" id="expStatus">
            <option value="">All Statuses</option>
            <option value="Open">Open</option>
            <option value="Resolved">Resolved</option>
          </select>
        </div>
        <div id="explorerResults">Loading findings...</div>
      </div>
    </div>
  `;

  const fetchFiltered = async () => {
    const q = new URLSearchParams();
    const sev = document.getElementById('expSeverity').value;
    const cat = document.getElementById('expCategory').value;
    const web = document.getElementById('expWebsite').value.trim();
    const date = document.getElementById('expDate').value;
    const status = document.getElementById('expStatus').value;
    if (sev) q.set('severity', sev);
    if (cat) q.set('category', cat);
    if (web) q.set('website', web);
    if (date) q.set('date', date);
    if (status) q.set('status', status);

    const res = await fetch(`/api/findings?${q.toString()}`);
    const data = await res.json();
    const items = data.findings || [];
    document.getElementById('explorerCountPill').textContent = `${items.length} Finding(s) (${data.storageMode === 'mysql' ? 'MySQL' : 'Session'})`;
    const box = document.getElementById('explorerResults');
    if (items.length === 0) {
      box.innerHTML = `<p style="font-size:13px;color:var(--sp-text-muted);">No matching issues found. Run a website check first or adjust your filters.</p>`;
      return;
    }
    box.innerHTML = renderFindingsList(items.map((f) => ({
      ...f,
      title: `${f.title} [${f.url}]`,
    })));
  };

  ['expSeverity', 'expCategory', 'expDate', 'expStatus'].forEach((id) => {
    document.getElementById(id).addEventListener('change', fetchFiltered);
  });
  document.getElementById('expWebsite').addEventListener('input', fetchFiltered);
  await fetchFiltered();
}

function renderTrendsChart(scans = []) {
  const ordered = scans.slice(0, 12).reverse().filter((s) => typeof s.securityScore === 'number');
  if (ordered.length < 2) {
    return `<p style="font-size:13px;color:var(--sp-text-muted);">Run at least 2 scans to visualize historical security score trends.</p>`;
  }

  const w = 720;
  const h = 190;
  const pad = 32;
  const xStep = (w - pad * 2) / Math.max(1, ordered.length - 1);
  const pts = ordered.map((s, idx) => {
    const x = pad + idx * xStep;
    const y = h - pad - ((s.securityScore / 100) * (h - pad * 2));
    return { x, y, s };
  });
  const poly = pts.map((p) => `${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(' ');

  return `
    <svg class="sp-trend-svg" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none">
      <line x1="${pad}" y1="${pad}" x2="${pad}" y2="${h - pad}" stroke="#cbd5e1" stroke-width="1" />
      <line x1="${pad}" y1="${h - pad}" x2="${w - pad}" y2="${h - pad}" stroke="#cbd5e1" stroke-width="1" />
      <polyline fill="none" stroke="#2563eb" stroke-width="2.5" points="${poly}" />
      ${pts.map((p) => `
        <circle cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="4.5" fill="#2563eb" />
        <text x="${p.x.toFixed(1)}" y="${Math.max(14, p.y - 10).toFixed(1)}" fill="#1e293b" font-size="11" text-anchor="middle">${p.s.securityScore}</text>
      `).join('')}
    </svg>
  `;
}

async function loadComparePanel() {
  els.body.classList.add('has-view');
  els.navStrip.classList.remove('hidden');
  els.mainContainer.classList.remove('hidden');
  setSectionUI('compare');

  const res = await fetch('/api/history?limit=30');
  const data = await res.json();
  const scans = data.scans || [];

  const optionsHtml = scans.map((s) =>
    `<option value="${escapeHtml(s.id)}">#${escapeHtml(s.id)} | ${escapeHtml(s.url)} | Score: ${s.securityScore ?? '-'} (${escapeHtml(new Date(s.scannedAt).toLocaleTimeString())})</option>`
  ).join('');

  els.panelCompare.innerHTML = `
    <div class="sp-card">
      <div class="sp-card-header">
        <h2 class="sp-card-title">Security Trends</h2>
        <span class="sp-meta-pill">${scans.length} Scan(s) Recorded</span>
      </div>
      <div class="sp-card-body">${renderTrendsChart(scans)}</div>
    </div>

    <div class="sp-card">
      <div class="sp-card-header">
        <h2 class="sp-card-title">Compare Two Security Scans</h2>
      </div>
      <div class="sp-card-body">
        ${scans.length < 2 ? `<p style="font-size:13px;color:var(--sp-text-muted);">Run at least 2 scans so you can compare an older scan against a newer one to see what improved.</p>` : `
          <div class="sp-filter-bar">
            <div>
              <label style="font-size:11px;color:var(--sp-text-muted);display:block;margin-bottom:4px;">Older Scan (Before)</label>
              <select class="sp-select" id="cmpBase">${optionsHtml}</select>
            </div>
            <div>
              <label style="font-size:11px;color:var(--sp-text-muted);display:block;margin-bottom:4px;">Newer Scan (After)</label>
              <select class="sp-select" id="cmpTarget">${optionsHtml}</select>
            </div>
            <div style="display:flex;align-items:flex-end;">
              <button type="button" class="sp-primary-btn" style="height:38px;width:100%;" id="runCompareBtn">Compare Scans</button>
            </div>
          </div>
          <div id="compareOutput"></div>
        `}
      </div>
    </div>
  `;

  if (scans.length >= 2) {
    document.getElementById('cmpBase').selectedIndex = 1;
    document.getElementById('cmpTarget').selectedIndex = 0;

    const doCompare = async () => {
      const baseId = document.getElementById('cmpBase').value;
      const targetId = document.getElementById('cmpTarget').value;
      const out = document.getElementById('compareOutput');
      const cmpRes = await fetch(`/api/compare?baseId=${encodeURIComponent(baseId)}&targetId=${encodeURIComponent(targetId)}`);
      const cmpData = await cmpRes.json();
      if (!cmpRes.ok) {
        out.innerHTML = `<p class="c-bad">${escapeHtml(cmpData.error || 'Comparison failed')}</p>`;
        return;
      }
      const c = cmpData.comparison;
      const deltaStr = c.scoreDelta > 0 ? `+${c.scoreDelta}` : `${c.scoreDelta}`;
      out.innerHTML = `
        <div class="sp-kv-grid" style="margin-bottom:14px;">
          <div class="sp-kv-item"><div class="sp-kv-label">Score Change</div><div class="sp-kv-value ${c.scoreDelta >= 0 ? 'c-good' : 'c-bad'}">${deltaStr} pts (${c.baseScan.securityScore} &rarr; ${c.targetScan.securityScore})</div></div>
          <div class="sp-kv-item"><div class="sp-kv-label">Newly Discovered</div><div class="sp-kv-value c-bad">${c.summary.newCount}</div></div>
          <div class="sp-kv-item"><div class="sp-kv-label">Resolved Findings</div><div class="sp-kv-value c-good">${c.summary.resolvedCount}</div></div>
          <div class="sp-kv-item"><div class="sp-kv-label">Unchanged Findings</div><div class="sp-kv-value">${c.summary.unchangedCount}</div></div>
        </div>
        ${c.improvements.length ? `<div class="sp-disclaimer"><strong>Improvements:</strong> ${escapeHtml(c.improvements.join('; '))}</div>` : ''}
        <h3 style="font-size:14px;margin:14px 0 8px;">Newly Discovered (${c.newFindings.length})</h3>
        ${renderFindingsList(c.newFindings)}
        <h3 style="font-size:14px;margin:14px 0 8px;">Resolved (${c.resolvedFindings.length})</h3>
        ${renderFindingsList(c.resolvedFindings)}
      `;
    };

    document.getElementById('runCompareBtn').addEventListener('click', doCompare);
    await doCompare();
  }
}

async function loadHistoryPanel() {
  els.body.classList.add('has-view');
  els.navStrip.classList.remove('hidden');
  els.mainContainer.classList.remove('hidden');
  setSectionUI('history');

  els.panelHistory.innerHTML = `<div class="sp-card"><div class="sp-card-body">Loading scan history...</div></div>`;

  try {
    const res = await fetch('/api/history?limit=30');
    const data = await res.json();
    const scans = data.scans || [];
    const storageLabel = data.dbConnected ? 'MySQL Connected' : 'Session Memory (MySQL Offline)';

    els.panelHistory.innerHTML = `
      <div class="sp-card">
        <div class="sp-card-header">
          <h2 class="sp-card-title">Security &amp; Performance Scan History (${scans.length})</h2>
          <div style="display:flex;gap:8px;align-items:center;">
            <span class="sp-badge ${data.dbConnected ? 'good' : 'needs-improvement'}">${storageLabel}</span>
            <button type="button" class="sp-btn-link outlined" id="refreshHistoryBtn">Refresh</button>
          </div>
        </div>
        <div class="sp-card-body">
          ${!data.dbConnected ? `<div class="sp-disclaimer" style="margin-top:0;margin-bottom:14px;">Database is not connected (${escapeHtml(data.error || 'set DB_HOST in .env')}). Scans from this visit are stored in temporary memory only.</div>` : ''}
          ${scans.length === 0 ? '<p style="font-size:13px;color:var(--sp-text-muted);">No scans recorded yet.</p>' : `
            <div class="sp-table-wrap">
              <table class="sp-table">
                <thead>
                  <tr><th>ID</th><th>URL</th><th>Security</th><th>Perf</th><th>A11y</th><th>BP</th><th>SEO</th><th>Issues</th><th>Timestamp</th><th>Actions</th></tr>
                </thead>
                <tbody>
                  ${scans.map((s) => `
                    <tr>
                      <td class="sp-mono">#${escapeHtml(s.id)}</td>
                      <td style="max-width:240px;word-break:break-all;">${escapeHtml(s.url)}</td>
                      <td class="sp-mono"><strong>${s.securityScore ?? '-'}</strong></td>
                      <td class="sp-mono">${s.performanceScore ?? '-'}</td>
                      <td class="sp-mono">${s.accessibilityScore ?? '-'}</td>
                      <td class="sp-mono">${s.bestPracticesScore ?? '-'}</td>
                      <td class="sp-mono">${s.seoScore ?? '-'}</td>
                      <td class="sp-mono">${s.issueCount ?? 0}</td>
                      <td style="font-size:12px;">${escapeHtml(new Date(s.scannedAt).toLocaleString())}</td>
                      <td style="white-space:nowrap;">
                        <button type="button" class="sp-btn-link outlined history-view-btn" data-id="${escapeHtml(s.id)}">Open</button>
                        <button type="button" class="sp-btn-link history-del-btn" data-id="${escapeHtml(s.id)}" style="color:var(--st-bad-text);">Delete</button>
                      </td>
                    </tr>
                  `).join('')}
                </tbody>
              </table>
            </div>
          `}
        </div>
      </div>
    `;

    document.getElementById('refreshHistoryBtn')?.addEventListener('click', loadHistoryPanel);

    document.querySelectorAll('.history-view-btn').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const id = btn.getAttribute('data-id');
        const r = await fetch(`/api/history/${encodeURIComponent(id)}`);
        const d = await r.json();
        if (!r.ok || !d.scan) return showToast(d.error || 'Failed to open scan');
        const scan = d.scan;
        const payload = {
          lhr: scan.lhr,
          finalUrl: scan.url,
          prewarmed: Boolean(scan.prewarmed),
          storageMode: d.storageMode,
          security: {
            analyzedAt: scan.scannedAt,
            requestedUrl: scan.url,
            finalUrl: scan.url,
            score: scan.securityScore,
            rating: scan.securityRating || secColor(scan.securityScore).label,
            totalDeduction: scan.securityScore != null ? 100 - scan.securityScore : 0,
            severityCounts: { Critical: 0, High: 0, Medium: 0, Low: 0, Informational: 0 },
            disclaimer: 'Retrieved from saved scan record.',
            ssl: scan.ssl || {},
            headers: scan.headers || { checks: [] },
            cookies: scan.cookies || { cookies: [], totalCookies: 0 },
            technologies: scan.technologies || {},
            misconfigurations: scan.misconfigurations || {},
            findings: scan.findings || [],
          },
        };
        for (const f of payload.security.findings) {
          if (payload.security.severityCounts[f.severity] !== undefined) {
            payload.security.severityCounts[f.severity] += 1;
          }
        }
        state.activeUrl = scan.url;
        setStrategyUI(scan.strategy || 'mobile');
        els.urlInput.value = scan.url;
        updateClearButton();
        state.reportCache.set(`${scan.url}::${state.strategy}`, payload);
        state.activeSection = 'overview';
        renderAllReportSections(payload);
      });
    });

    document.querySelectorAll('.history-del-btn').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const id = btn.getAttribute('data-id');
        const r = await fetch(`/api/history/${encodeURIComponent(id)}`, { method: 'DELETE' });
        if (!r.ok) return showToast('Delete failed');
        showToast(`Deleted scan #${id}`);
        loadHistoryPanel();
      });
    });
  } catch (err) {
    els.panelHistory.innerHTML = `<div class="sp-error-banner">${escapeHtml(err.message)}</div>`;
  }
}

function renderFileScanResult(result) {
  const host = document.getElementById('fileScanResultHost');
  if (!host) return;

  const badgeCls = result.verdict === 'Malicious'
    ? 'bad'
    : (result.verdict === 'Suspicious' ? 'medium' : 'good');
  const scoreColor = result.verdict === 'Malicious'
    ? 'c-bad'
    : (result.verdict === 'Suspicious' ? 'c-needs' : 'c-good');
  const st = result.stats || {};

  host.innerHTML = `
    <div class="sp-card" style="margin-top:16px;">
      <div class="sp-card-header">
        <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;">
          <h3 class="sp-card-title">Malware Scan Result: ${escapeHtml(result.filename)}</h3>
          <span class="sp-badge ${badgeCls}">${escapeHtml(result.threatStatus)}</span>
        </div>
        <span class="sp-badge ${scoreColor}">Safety Score: ${result.score} / 100</span>
      </div>
      <div class="sp-card-body">
        <div class="sp-vt-stats">
          <div class="sp-sev-box">
            <div class="sp-sev-num c-bad">${st.malicious ?? 0}</div>
            <div class="sp-sev-lbl">Malicious Flagged</div>
          </div>
          <div class="sp-sev-box">
            <div class="sp-sev-num c-needs">${st.suspicious ?? 0}</div>
            <div class="sp-sev-lbl">Suspicious Flagged</div>
          </div>
          <div class="sp-sev-box">
            <div class="sp-sev-num c-good">${st.clean ?? 0}</div>
            <div class="sp-sev-lbl">Engines Clean</div>
          </div>
          <div class="sp-sev-box">
            <div class="sp-sev-num">${st.totalEngines ?? 0}</div>
            <div class="sp-sev-lbl">Static Engines</div>
          </div>
        </div>

        <div class="sp-info-grid" style="margin-top:14px;">
          <div class="sp-info-row"><span>Declared Extension: </span><strong>${escapeHtml(result.declaredExtension || 'None')}</strong></div>
          <div class="sp-info-row"><span>Detected Magic Type: </span><strong>${escapeHtml(result.detectedType || 'Unknown')}</strong></div>
          <div class="sp-info-row"><span>File Size: </span><strong>${Number.isFinite(Number(result.sizeBytes)) ? Number(result.sizeBytes).toLocaleString() : escapeHtml(result.sizeBytes ?? 0)} bytes</strong></div>
          <div class="sp-info-row"><span>Shannon Entropy: </span><strong>${Number.isFinite(Number(result.entropy)) ? Number(result.entropy).toFixed(2) : escapeHtml(result.entropy ?? '0.00')} bits/byte</strong></div>
          <div class="sp-info-row"><span>SHA-256: </span><strong class="sp-mono" style="word-break:break-all;">${escapeHtml(result.sha256)}</strong></div>
          <div class="sp-info-row"><span>MD5: </span><strong class="sp-mono" style="word-break:break-all;">${escapeHtml(result.md5)}</strong></div>
        </div>

        <h4 style="margin:18px 0 8px;font-size:14px;">Static Engine Breakdown (${st.totalEngines ?? 0} Local Analyzers)</h4>
        <div class="sp-table-wrap">
          <table class="sp-table">
            <thead>
              <tr>
                <th>Analyzer Engine</th>
                <th>Verdict</th>
              </tr>
            </thead>
            <tbody>
              ${(result.engineResults || []).map((e) => {
                const cls = e.verdict === 'Malicious' ? 'bad' : (e.verdict === 'Suspicious' ? 'medium' : 'good');
                return `
                  <tr>
                    <td><strong>${escapeHtml(e.engine)}</strong></td>
                    <td><span class="sp-badge ${cls}">${escapeHtml(e.verdict)}</span></td>
                  </tr>
                `;
              }).join('')}
            </tbody>
          </table>
        </div>

        <h4 style="margin:18px 0 8px;font-size:14px;">Detected Threats &amp; Indicators (${(result.detections || []).length})</h4>
        ${(result.detections || []).length === 0
          ? `<p class="c-good" style="font-size:13px;font-weight:500;">No known malware hashes, malicious signatures, spoofed headers, or suspicious payloads were detected.</p>`
          : renderFindingsList(result.detections.map((d) => ({
            title: `${d.name} (${d.engine})`,
            severity: d.severity,
            category: d.engine,
            description: `${d.engine} flagged this uploaded file.`,
            impact: 'Uploaded file exhibits malware or suspicious payload indicators.',
            evidence: d.evidence,
            recommendation: d.recommendation,
          })))}

        <div class="sp-disclaimer">This offline check looks for known malware signatures, disguised file types, scrambled/packed data, and risky scripts without ever opening or running the file. A clean result means no known rules matched &mdash; it cannot guarantee a brand-new unknown threat isn&apos;t present.</div>
      </div>
    </div>
  `;
}

async function scanUploadedBinary({ filename, body, contentType, headers = {} }) {
  const statusEl = document.getElementById('fileScanStatus');
  const host = document.getElementById('fileScanResultHost');
  if (statusEl) statusEl.textContent = `Scanning "${filename}" in memory...`;
  if (host) host.innerHTML = '';

  try {
    const res = await fetch('/api/scan-file', {
      method: 'POST',
      headers: {
        'Content-Type': contentType,
        ...headers,
      },
      body,
    });
    const data = await res.json();
    if (!res.ok || !data.result) throw new Error(data.error || 'File malware scan failed');
    if (statusEl) statusEl.textContent = `Completed: ${data.result.threatStatus}`;
    renderFileScanResult(data.result);
    showToast(`File scanned: ${data.result.verdict}`);
  } catch (err) {
    if (statusEl) statusEl.textContent = '';
    if (host) host.innerHTML = `<div class="sp-error-banner" style="margin-top:14px;">${escapeHtml(err.message)}</div>`;
  }
}

async function loadFileScannerPanel() {
  els.body.classList.add('has-view');
  els.navStrip.classList.remove('hidden');
  els.mainContainer.classList.remove('hidden');
  setSectionUI('filescan');

  els.panelFileScan.innerHTML = `
    <div class="sp-card">
      <div class="sp-card-header">
        <div>
          <h2 class="sp-card-title">Offline File Malware Scanner</h2>
          <p style="font-size:12.5px;color:var(--sp-text-muted);margin-top:4px;">
            Upload any file (up to 10 MB) to check it safely in memory against known malware fingerprints, suspicious scripts, disguised file types, hidden/packed data, and risky PDFs &mdash; nothing is sent to outside services.
          </p>
        </div>
        <span class="sp-meta-pill">5 Local Checks &middot; In-Memory Only</span>
      </div>
      <div class="sp-card-body">
        <div class="sp-dropzone" id="fileDropZone" tabindex="0" role="button" aria-label="Choose or drop a file to scan for malware">
          <div class="sp-dropzone-title" id="fileDropTitle">Click to choose a file or drag &amp; drop here</div>
          <div class="sp-dropzone-sub">Files are checked safely in memory, never saved to disk or opened, and never sent anywhere else.</div>
          <input type="file" id="malwareFileInput" class="hidden" />
        </div>

        <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-top:14px;">
          <button type="button" class="sp-scan-btn" id="runFileScanBtn" style="padding:8px 16px;font-size:13px;" disabled>Scan Uploaded File</button>
          <button type="button" class="sp-btn-link outlined" id="testEicarBtn">Test Safe EICAR Malware File</button>
          <button type="button" class="sp-btn-link outlined" id="testSpoofBtn">Test Disguised .pdf.exe Sample</button>
          <span id="fileScanStatus" style="font-size:12.5px;color:var(--sp-text-muted);"></span>
        </div>

        <div id="fileScanResultHost"></div>
      </div>
    </div>
  `;

  let selectedFile = null;
  const dropZone = document.getElementById('fileDropZone');
  const fileInput = document.getElementById('malwareFileInput');
  const dropTitle = document.getElementById('fileDropTitle');
  const scanBtn = document.getElementById('runFileScanBtn');

  const formatSelectedDropTitle = (file) => {
    const formattedSize = Number.isFinite(Number(file.size)) ? Number(file.size).toLocaleString() : file.size;
    return `Selected: ${file.name} (${formattedSize} bytes)`;
  };

  const selectFile = (file) => {
    if (!file) return;
    selectedFile = file;
    dropTitle.textContent = formatSelectedDropTitle(file);
    scanBtn.disabled = false;
  };

  fileInput.addEventListener('click', (e) => {
    e.stopPropagation();
  });
  dropZone.addEventListener('click', () => {
    fileInput.value = '';
    fileInput.click();
  });
  dropZone.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      fileInput.value = '';
      fileInput.click();
    }
  });
  fileInput.addEventListener('change', () => {
    if (fileInput.files && fileInput.files[0]) selectFile(fileInput.files[0]);
  });

  dropZone.addEventListener('dragover', (e) => {
    e.preventDefault();
    dropZone.classList.add('dragover');
  });
  dropZone.addEventListener('dragleave', () => dropZone.classList.remove('dragover'));
  dropZone.addEventListener('drop', (e) => {
    e.preventDefault();
    dropZone.classList.remove('dragover');
    if (e.dataTransfer?.files && e.dataTransfer.files[0]) {
      fileInput.value = '';
      selectFile(e.dataTransfer.files[0]);
    }
  });

  scanBtn.addEventListener('click', () => {
    if (!selectedFile) return;
    dropTitle.textContent = formatSelectedDropTitle(selectedFile);
    scanUploadedBinary({
      filename: selectedFile.name,
      contentType: 'application/octet-stream',
      headers: { 'X-File-Name': encodeURIComponent(selectedFile.name) },
      body: selectedFile,
    });
  });

  document.getElementById('testEicarBtn').addEventListener('click', () => {
    // Harmless industry-standard 68-byte EICAR AV test string built dynamically
    const eicarStr = `X5O!P%@AP[4\\PZX54(P^)7CC)7}${String.fromCharCode(36)}EICAR-STANDARD-ANTIVIRUS-TEST-FILE!${String.fromCharCode(36)}H+H*`;
    const encoded = btoa(eicarStr);
    fileInput.value = '';
    dropTitle.textContent = 'Demo sample: eicar-test.txt (68 bytes)';
    scanUploadedBinary({
      filename: 'eicar-test.txt',
      contentType: 'application/json',
      body: JSON.stringify({ filename: 'eicar-test.txt', contentBase64: encoded }),
    });
  });

  document.getElementById('testSpoofBtn').addEventListener('click', () => {
    const fakePdfExe = `MZ${'\x90\x00\x03\x00'}This program cannot be run in DOS mode`;
    fileInput.value = '';
    dropTitle.textContent = 'Demo sample: invoice_report.pdf.exe';
    scanUploadedBinary({
      filename: 'invoice_report.pdf.exe',
      contentType: 'application/json',
      body: JSON.stringify({ filename: 'invoice_report.pdf.exe', contentBase64: btoa(fakePdfExe) }),
    });
  });
}

function renderAllReportSections(payload) {
  const { lhr, finalUrl, prewarmed, storageMode } = payload;

  els.testedUrlLink.textContent = finalUrl || state.activeUrl;
  els.testedUrlLink.href = finalUrl || state.activeUrl;

  const capturedAt = payload.security?.analyzedAt || lhr?.fetchTime || new Date().toISOString();
  els.reportTimestamp.textContent = `Assessed at ${new Date(capturedAt).toLocaleString()}`;
  els.reportStorageBadge.textContent = storageMode === 'mysql' ? 'Saved to MySQL' : 'Session Memory';
  els.reportEngineBadge.textContent = `Lighthouse ${lhr?.lighthouseVersion || '12.8.2'}`;
  els.reportPrewarmBadge.textContent = prewarmed ? 'Prewarmed' : 'Cold Load';

  renderOverviewPanel(payload);
  renderThreatIntelPanel(payload);
  renderModulesPanel(payload);

  els.lighthouseMount.textContent = '';
  if (lhr && lhr.categories) {
    const reportEl = renderReport(lhr, { omitTopbar: true, disableDarkMode: true });
    els.lighthouseMount.appendChild(reportEl);
  }

  [els.copyLinkBtn, els.exportJsonBtn, els.exportHtmlBtn, els.exportSecHtmlBtn, els.exportPdfBtn]
    .forEach((b) => b.classList.remove('hidden'));

  const nextSec = ['history', 'explorer', 'compare', 'filescan'].includes(state.activeSection) ? 'overview' : state.activeSection;
  setSectionUI(nextSec);
}

async function runAnalysis(targetUrl, strategy, forceRefresh = false) {
  if (!targetUrl || state.isAnalyzing) return;

  state.activeUrl = targetUrl;
  setStrategyUI(strategy);
  syncQueryParams(targetUrl, strategy);

  els.body.classList.add('has-view');
  els.navStrip.classList.remove('hidden');
  els.mainContainer.classList.remove('hidden');

  const cacheKey = `${targetUrl}::${strategy}`;
  if (!forceRefresh && state.reportCache.has(cacheKey)) {
    els.errorBanner.classList.add('hidden');
    renderAllReportSections(state.reportCache.get(cacheKey));
    return;
  }

  state.abortController = new AbortController();
  setLoadingUI(true, strategy);

  try {
    const prewarm = els.prewarmCheck.checked ? '&prewarm=1' : '';
    const res = await fetch(
      `/api/analyze?url=${encodeURIComponent(targetUrl)}&strategy=${encodeURIComponent(strategy)}${prewarm}`,
      { signal: state.abortController.signal }
    );
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Analysis failed');

    state.reportCache.set(cacheKey, data);
    if (state.activeUrl === targetUrl && state.strategy === strategy) {
      renderAllReportSections(data);
    }
  } catch (err) {
    if (err.name === 'AbortError') {
      els.errorText.textContent = 'Scan cancelled by user.';
      els.errorBanner.classList.remove('hidden');
      showToast('Scan cancelled');
    } else {
      els.errorText.textContent = err.message || 'Failed to assess target URL.';
      els.errorBanner.classList.remove('hidden');
    }
  } finally {
    state.abortController = null;
    setLoadingUI(false, strategy);
  }
}

function resetToHome() {
  if (state.isAnalyzing && state.abortController) {
    state.abortController.abort();
  }
  state.activeUrl = '';
  els.body.classList.remove('has-view');
  els.navStrip.classList.add('hidden');
  els.mainContainer.classList.add('hidden');
  els.errorBanner.classList.add('hidden');
  [els.copyLinkBtn, els.exportJsonBtn, els.exportHtmlBtn, els.exportSecHtmlBtn, els.exportPdfBtn]
    .forEach((b) => b.classList.add('hidden'));
  els.urlInput.value = '';
  updateClearButton();
  syncQueryParams('', 'mobile');
  els.urlInput.focus();
}

// Event Listeners
els.urlInput.addEventListener('input', updateClearButton);
els.clearBtn.addEventListener('click', () => {
  els.urlInput.value = '';
  updateClearButton();
  els.urlInput.focus();
});

els.searchForm.addEventListener('submit', (e) => {
  e.preventDefault();
  if (state.isAnalyzing) return;
  const normalized = normalizeUrl(els.urlInput.value);
  if (!normalized) return els.urlInput.focus();
  els.urlInput.value = normalized;
  updateClearButton();
  if (['filescan', 'explorer', 'compare', 'history'].includes(state.activeSection)) {
    state.activeSection = 'overview';
  }
  runAnalysis(normalized, state.strategy, true);
});

els.cancelBtn.addEventListener('click', () => {
  if (state.abortController) state.abortController.abort();
});

els.tabMobile.addEventListener('click', () => {
  if (state.strategy === 'mobile' || !state.activeUrl || state.isAnalyzing) return;
  runAnalysis(state.activeUrl, 'mobile', false);
});

els.tabDesktop.addEventListener('click', () => {
  if (state.strategy === 'desktop' || !state.activeUrl || state.isAnalyzing) return;
  runAnalysis(state.activeUrl, 'desktop', false);
});

[
  els.secTabOverview,
  els.secTabThreatIntel,
  els.secTabFileScan,
  els.secTabModules,
  els.secTabExplorer,
  els.secTabCompare,
  els.secTabPerformance,
  els.secTabHistory,
].forEach((tabBtn) => {
  tabBtn.addEventListener('click', () => {
    const sec = tabBtn.getAttribute('data-section');
    if (sec === 'filescan') loadFileScannerPanel();
    else if (sec === 'explorer') loadExplorerPanel();
    else if (sec === 'compare') loadComparePanel();
    else if (sec === 'history') loadHistoryPanel();
    else setSectionUI(sec);
  });
});

els.openFileScanBtn.addEventListener('click', () => { if (!state.isAnalyzing) loadFileScannerPanel(); });
els.openExplorerBtn.addEventListener('click', () => { if (!state.isAnalyzing) loadExplorerPanel(); });
els.openCompareBtn.addEventListener('click', () => { if (!state.isAnalyzing) loadComparePanel(); });
els.openHistoryBtn.addEventListener('click', () => { if (!state.isAnalyzing) loadHistoryPanel(); });

document.querySelectorAll('.sp-chip[data-url]').forEach((chip) => {
  chip.addEventListener('click', () => {
    if (state.isAnalyzing) return;
    const url = chip.getAttribute('data-url');
    els.urlInput.value = url;
    updateClearButton();
    state.activeSection = 'overview';
    runAnalysis(url, state.strategy, true);
  });
});

els.brandReset.addEventListener('click', (e) => {
  e.preventDefault();
  resetToHome();
});

els.copyLinkBtn.addEventListener('click', async () => {
  try {
    await navigator.clipboard.writeText(window.location.href);
    showToast('Assessment link copied');
  } catch (_) {
    showToast('Unable to copy link');
  }
});

els.exportJsonBtn.addEventListener('click', () => {
  const payload = state.reportCache.get(`${state.activeUrl}::${state.strategy}`);
  if (!payload?.lhr) return;
  const blob = new Blob([JSON.stringify(payload.lhr, null, 2)], { type: 'application/json' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = `securepage-lighthouse-${state.strategy}-${Date.now()}.json`;
  a.click();
  URL.revokeObjectURL(a.href);
});

els.exportHtmlBtn.addEventListener('click', async () => {
  const payload = state.reportCache.get(`${state.activeUrl}::${state.strategy}`);
  if (!payload?.lhr) return;
  const res = await fetch('/api/export-html', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ lhr: payload.lhr }),
  });
  if (!res.ok) return showToast('Lighthouse HTML export failed');
  const blob = new Blob([await res.text()], { type: 'text/html' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = `securepage-lighthouse-${state.strategy}-${Date.now()}.html`;
  a.click();
  URL.revokeObjectURL(a.href);
});

els.exportSecHtmlBtn.addEventListener('click', async () => {
  const payload = state.reportCache.get(`${state.activeUrl}::${state.strategy}`);
  if (!payload?.security) return;
  const res = await fetch('/api/reports/security-html', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      security: payload.security,
      lhr: payload.lhr,
      threatIntel: payload.threatIntel,
      combinedRisk: payload.combinedRisk,
    }),
  });
  if (!res.ok) return showToast('Security HTML export failed');
  const blob = new Blob([await res.text()], { type: 'text/html' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = `securepage-security-report-${Date.now()}.html`;
  a.click();
  URL.revokeObjectURL(a.href);
});

els.exportPdfBtn.addEventListener('click', async () => {
  const payload = state.reportCache.get(`${state.activeUrl}::${state.strategy}`);
  if (!payload?.security) return;
  const res = await fetch('/api/reports/security-pdf', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      security: payload.security,
      lhr: payload.lhr,
      threatIntel: payload.threatIntel,
      combinedRisk: payload.combinedRisk,
    }),
  });
  if (!res.ok) return showToast('Security PDF export failed');
  const blob = await res.blob();
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = `securepage-security-report-${Date.now()}.pdf`;
  a.click();
  URL.revokeObjectURL(a.href);
});

(function initFromUrl() {
  const params = new URLSearchParams(window.location.search);
  const initialUrl = normalizeUrl(params.get('url') || '');
  const formFactor = params.get('form_factor') === 'desktop' ? 'desktop' : 'mobile';
  setStrategyUI(formFactor);
  if (initialUrl) {
    els.urlInput.value = initialUrl;
    updateClearButton();
    runAnalysis(initialUrl, formFactor, true);
  }
})();
