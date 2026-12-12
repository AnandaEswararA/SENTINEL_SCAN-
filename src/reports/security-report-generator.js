/**
 * Module 3.D (HTML): Executive Security Audit & Performance HTML Report Generator
 */
function esc(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function scorePct(score01) {
  return typeof score01 === 'number' ? Math.round(score01 * 100) : 'N/A';
}

function generateSecurityHtmlReport({ security, lhr = null, threatIntel = null, combinedRisk = null }) {
  if (!security) throw new Error('Security assessment payload is required');

  const cats = lhr?.categories || {};
  const audits = lhr?.audits || {};
  const ssl = security.ssl || {};
  const cert = ssl.certificate || {};
  const headers = security.headers?.checks || [];
  const cookies = security.cookies?.cookies || [];
  const findings = security.findings || [];
  const tech = security.technologies || {};
  const counts = security.severityCounts || {};

  const techTags = [
    ...(tech.webServer || []).map((t) => `Web Server: ${t.name}${t.version ? `/${t.version}` : ''}`),
    ...(tech.frameworks || []).map((t) => `Framework: ${t.name}${t.version ? `/${t.version}` : ''}`),
    ...(tech.languages || []).map((t) => `Language: ${t.name}${t.version ? `/${t.version}` : ''}`),
    ...(tech.cdn || []).map((t) => `CDN: ${t.name}`),
    ...(tech.platforms || []).map((t) => `Platform: ${t.name}`),
  ];

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>SecurePage Security Assessment Report - ${esc(security.finalUrl || security.requestedUrl)}</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Arial, sans-serif; margin: 0; padding: 32px; background: #0b0f17; color: #e5e7eb; line-height: 1.5; }
    .wrap { max-width: 1000px; margin: 0 auto; }
    .header { border-bottom: 2px solid #1f2937; padding-bottom: 18px; margin-bottom: 24px; display: flex; justify-content: space-between; align-items: flex-end; flex-wrap: wrap; gap: 12px; }
    h1 { margin: 0; font-size: 24px; color: #38bdf8; }
    h2 { font-size: 18px; margin: 26px 0 12px; color: #f9fafb; border-left: 3px solid #38bdf8; padding-left: 10px; }
    .meta { font-size: 13px; color: #9ca3af; }
    .score-box { background: #111827; border: 1px solid #1f2937; border-radius: 8px; padding: 18px; display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; }
    .stat { background: #0f172a; border: 1px solid #1e293b; border-radius: 6px; padding: 12px; }
    .stat-k { font-size: 11px; text-transform: uppercase; color: #9ca3af; }
    .stat-v { font-size: 20px; font-weight: 700; margin-top: 4px; color: #f8fafc; }
    table { width: 100%; border-collapse: collapse; background: #111827; border: 1px solid #1f2937; font-size: 13px; }
    th, td { padding: 10px 12px; border-bottom: 1px solid #1f2937; text-align: left; vertical-align: top; }
    th { background: #0f172a; color: #9ca3af; font-size: 12px; }
    .badge { display: inline-block; padding: 2px 8px; border-radius: 10px; font-size: 11px; font-weight: 600; }
    .Critical, .High { background: #450a0a; color: #fca5a5; }
    .Medium { background: #422006; color: #fcd34d; }
    .Low { background: #082f49; color: #7dd3fc; }
    .Informational, .good { background: #052e16; color: #86efac; }
    .finding { background: #111827; border: 1px solid #1f2937; border-radius: 6px; padding: 14px; margin-bottom: 12px; }
    .note { margin-top: 12px; padding: 10px 12px; background: #111827; border: 1px solid #1f2937; border-radius: 6px; font-size: 12px; color: #9ca3af; }
    pre { background: #0b0f17; border: 1px solid #1f2937; padding: 8px 10px; border-radius: 4px; overflow-x: auto; font-size: 12px; color: #cbd5e1; }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="header">
      <div>
        <h1>SecurePage Security Assessment Report</h1>
        <div class="meta">Target: <strong>${esc(security.finalUrl || security.requestedUrl)}</strong></div>
        <div class="meta">Scan Timestamp: ${esc(security.analyzedAt || new Date().toISOString())}</div>
      </div>
      <div class="meta">HTTP Status: ${esc(security.httpStatus ?? 'N/A')}</div>
    </div>

    <div class="score-box">
      <div class="stat"><div class="stat-k">Security Score</div><div class="stat-v">${esc(security.score)} / 100</div></div>
      <div class="stat"><div class="stat-k">Rating</div><div class="stat-v">${esc(security.rating)}</div></div>
      <div class="stat"><div class="stat-k">Critical / High</div><div class="stat-v">${esc((counts.Critical || 0) + (counts.High || 0))}</div></div>
      <div class="stat"><div class="stat-k">Medium / Low</div><div class="stat-v">${esc((counts.Medium || 0) + (counts.Low || 0))}</div></div>
      <div class="stat"><div class="stat-k">SSL / TLS</div><div class="stat-v" style="font-size:15px;">${esc(ssl.status || 'N/A')}</div></div>
    </div>
    <div class="note">${esc(security.disclaimer)}</div>

    <h2>SSL / TLS Configuration</h2>
    <table>
      <tr><th>HTTPS Enabled</th><td>${ssl.httpsEnabled ? 'Yes' : 'No'}</td><th>Certificate Valid</th><td>${ssl.certificateValid ? 'Valid' : 'Invalid / Untrusted'}</td></tr>
      <tr><th>Hostname Matched</th><td>${ssl.hostnameMatched ? 'Matched' : 'Mismatch / N/A'}</td><th>Protocol</th><td>${esc(ssl.protocolVersion || 'N/A')}</td></tr>
      <tr><th>Issuer</th><td>${esc(cert.issuer || 'N/A')}</td><th>Expires</th><td>${esc(cert.validTo || 'N/A')}</td></tr>
      <tr><th>HTTP -> HTTPS Redirect</th><td colspan="3">${ssl.httpRedirectsToHttps === true ? 'Verified' : ssl.httpRedirectsToHttps === false ? 'Not redirecting' : 'Not checked'}</td></tr>
    </table>

    <h2>OWASP HTTP Security Headers</h2>
    <table>
      <thead><tr><th>Header</th><th>Status</th><th>Severity</th><th>Value</th><th>Recommendation</th></tr></thead>
      <tbody>
        ${headers.map((h) => `
          <tr>
            <td><strong>${esc(h.name)}</strong></td>
            <td>${esc(h.status)}</td>
            <td><span class="badge ${esc(h.severity)}">${esc(h.severity)}</span></td>
            <td>${esc(h.value || 'Missing')}</td>
            <td>${esc(h.recommendation)}</td>
          </tr>
        `).join('')}
      </tbody>
    </table>

    <h2>Cookie Security Attributes (Values Redacted)</h2>
    ${cookies.length === 0 ? '<div class="note">No cookies returned by target response.</div>' : `
      <table>
        <thead><tr><th>Cookie Name</th><th>Expiration</th><th>Secure</th><th>HttpOnly</th><th>SameSite</th><th>Issues</th></tr></thead>
        <tbody>
          ${cookies.map((c) => `
            <tr>
              <td><strong>${esc(c.name)}</strong></td>
              <td>${esc(c.expiration)}</td>
              <td>${c.secure ? 'Yes' : 'No'}</td>
              <td>${c.httpOnly ? 'Yes' : 'No'}</td>
              <td>${esc(c.sameSite)}</td>
              <td>${esc(c.issues?.join(', ') || 'None')}</td>
            </tr>
          `).join('')}
        </tbody>
      </table>
    `}

    <h2>Technology Indicators</h2>
    <div class="note">${techTags.length ? esc(techTags.join(' | ')) : 'No public technology indicators detected.'}<br/>${esc(tech.disclaimer || '')}</div>

    <h2>Detected Findings &amp; Remediation (${findings.length})</h2>
    ${findings.length === 0 ? '<div class="note">No security configuration issues detected.</div>' : findings.map((f) => `
      <div class="finding">
        <div><span class="badge ${esc(f.severity)}">${esc(f.severity)}</span> <strong>${esc(f.title)}</strong> (${esc(f.category)}, ${esc(f.scoreImpact)} pts)</div>
        <p style="margin:6px 0;"><strong>Description:</strong> ${esc(f.description)}</p>
        <p style="margin:6px 0;"><strong>Evidence:</strong> ${esc(f.evidence)}</p>
        <p style="margin:6px 0;"><strong>Impact:</strong> ${esc(f.potentialImpact || f.whyItMatters)}</p>
        <p style="margin:6px 0;"><strong>Recommended Fix:</strong> ${esc(f.recommendation)}</p>
        ${f.secureExample ? `<pre>${esc(f.secureExample)}</pre>` : ''}
      </div>
    `).join('')}

    ${threatIntel ? `
      <h2>External Threat Intelligence &ndash; VirusTotal API v3</h2>
      <div class="score-box">
        <div class="stat"><div class="stat-k">Threat Status</div><div class="stat-v" style="font-size:16px;">${esc(threatIntel.threatStatus || 'Unknown')}</div></div>
        <div class="stat"><div class="stat-k">VT Intel Score</div><div class="stat-v">${threatIntel.score != null ? `${esc(threatIntel.score)} / 100` : 'Unknown'}</div></div>
        <div class="stat"><div class="stat-k">Detection Ratio</div><div class="stat-v">${esc(threatIntel.detectionRatio || 'N/A')}</div></div>
        <div class="stat"><div class="stat-k">Domain Reputation</div><div class="stat-v">${threatIntel.reputation != null ? esc(threatIntel.reputation) : 'N/A'}</div></div>
      </div>
      <div class="note">${esc(threatIntel.statusExplanation || threatIntel.error || '')} ${esc(threatIntel.disclaimer || '')}</div>
    ` : ''}

    ${combinedRisk ? `
      <h2>Combined Risk Summary</h2>
      <div class="note"><strong>Overall Risk Level:</strong> ${esc(combinedRisk.overallRiskLevel)} &mdash; ${esc(combinedRisk.scoringRuleSummary)}</div>
    ` : ''}

    ${lhr ? `
      <h2>Supporting Performance Summary (Google Lighthouse ${esc(lhr.lighthouseVersion || '12')})</h2>
      <div class="score-box">
        <div class="stat"><div class="stat-k">Performance</div><div class="stat-v">${scorePct(cats.performance?.score)}</div></div>
        <div class="stat"><div class="stat-k">Accessibility</div><div class="stat-v">${scorePct(cats.accessibility?.score)}</div></div>
        <div class="stat"><div class="stat-k">Best Practices</div><div class="stat-v">${scorePct(cats['best-practices']?.score)}</div></div>
        <div class="stat"><div class="stat-k">SEO</div><div class="stat-v">${scorePct(cats.seo?.score)}</div></div>
        <div class="stat"><div class="stat-k">LCP / CLS</div><div class="stat-v" style="font-size:15px;">${esc(audits['largest-contentful-paint']?.displayValue || 'N/A')} / ${esc(audits['cumulative-layout-shift']?.displayValue || 'N/A')}</div></div>
      </div>
    ` : ''}
  </div>
</body>
</html>`;
}

module.exports = { generateSecurityHtmlReport };
