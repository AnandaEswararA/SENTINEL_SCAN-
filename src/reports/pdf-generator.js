/**
 * Module 3.D (PDF): Zero-dependency valid PDF 1.4 Security Assessment Report Generator.
 */
function sanitizePdfText(str) {
  return String(str ?? '')
    .replace(/[^\x20-\x7e]/g, ' ')
    .replace(/\\/g, '\\\\')
    .replace(/\(/g, '\\(')
    .replace(/\)/g, '\\)');
}

function wrapText(text, maxChars = 88) {
  const words = String(text ?? '').replace(/\s+/g, ' ').trim().split(' ');
  const lines = [];
  let cur = '';
  for (const w of words) {
    if (!cur) cur = w;
    else if (cur.length + 1 + w.length <= maxChars) cur += ' ' + w;
    else {
      lines.push(cur);
      cur = w;
    }
  }
  if (cur) lines.push(cur);
  return lines.length ? lines : [''];
}

function generateSecurityPdfBuffer({ security, lhr = null, threatIntel = null, combinedRisk = null }) {
  if (!security) throw new Error('Security assessment payload is required');

  const lines = [];
  const pushHeading = (title) => {
    lines.push({ text: '', size: 8, bold: false });
    lines.push({ text: title, size: 13, bold: true });
    lines.push({ text: '-'.repeat(84), size: 9, bold: false });
  };
  const pushLine = (text, opts = {}) => {
    const maxChars = opts.size >= 13 ? 72 : 90;
    for (const part of wrapText(text, maxChars)) {
      lines.push({ text: part, size: opts.size || 10, bold: Boolean(opts.bold) });
    }
  };

  pushLine('SECUREPAGE - WEBSITE SECURITY ASSESSMENT REPORT', { size: 15, bold: true });
  pushLine(`Target URL: ${security.finalUrl || security.requestedUrl}`, { size: 10 });
  pushLine(`Scan Timestamp: ${security.analyzedAt || new Date().toISOString()}`, { size: 10 });
  pushLine(`Overall Security Score: ${security.score} / 100 (${security.rating})`, { size: 11, bold: true });

  const c = security.severityCounts || {};
  pushLine(
    `Severity Summary: Critical=${c.Critical || 0}, High=${c.High || 0}, Medium=${c.Medium || 0}, Low=${c.Low || 0}, Info=${c.Informational || 0}`
  );
  pushLine(`Note: ${security.disclaimer}`);

  pushHeading('1. SSL / TLS SECURITY CONFIGURATION');
  const ssl = security.ssl || {};
  const cert = ssl.certificate || {};
  pushLine(`HTTPS Enabled: ${ssl.httpsEnabled ? 'Yes' : 'No'} | Certificate Valid: ${ssl.certificateValid ? 'Yes' : 'No'} | Hostname Matched: ${ssl.hostnameMatched ? 'Yes' : 'No'}`);
  pushLine(`Status: ${ssl.status || 'Unknown'} | Protocol: ${ssl.protocolVersion || 'N/A'} | Issuer: ${cert.issuer || 'N/A'}`);
  pushLine(`Certificate Valid To: ${cert.validTo || 'N/A'} | HTTP->HTTPS Redirect: ${ssl.httpRedirectsToHttps === true ? 'Yes' : ssl.httpRedirectsToHttps === false ? 'No' : 'N/A'}`);

  pushHeading('2. OWASP HTTP SECURITY HEADERS');
  for (const h of security.headers?.checks || []) {
    pushLine(`[${h.status.toUpperCase()}] ${h.name} (${h.severity}): ${h.value || 'Missing'}`);
  }

  pushHeading('3. COOKIE SECURITY ANALYSIS (VALUES REDACTED)');
  const cookies = security.cookies?.cookies || [];
  if (cookies.length === 0) {
    pushLine('No Set-Cookie headers observed.');
  } else {
    for (const ck of cookies) {
      pushLine(`${ck.name} | ${ck.expiration} | Secure=${ck.secure} | HttpOnly=${ck.httpOnly} | SameSite=${ck.sameSite} | Issues: ${ck.issues?.join(', ') || 'None'}`);
    }
  }

  pushHeading('4. TECHNOLOGY INDICATORS');
  const tech = security.technologies || {};
  const techNames = [
    ...(tech.webServer || []),
    ...(tech.frameworks || []),
    ...(tech.languages || []),
    ...(tech.cdn || []),
    ...(tech.platforms || []),
  ].map((t) => `${t.name}${t.version ? `/${t.version}` : ''}`);
  pushLine(techNames.length ? `Indicators: ${techNames.join(', ')}` : 'No technology indicators observed.');

  pushHeading(`5. DETECTED FINDINGS & REMEDIATION (${(security.findings || []).length})`);
  for (const f of security.findings || []) {
    pushLine(`[${f.severity}] ${f.title} (${f.category}, ${f.scoreImpact} pts)`, { bold: true });
    pushLine(`  Evidence: ${f.evidence}`);
    pushLine(`  Impact: ${f.potentialImpact || f.whyItMatters}`);
    pushLine(`  Fix: ${f.recommendation}`);
  }

  if (threatIntel) {
    pushHeading('6. EXTERNAL THREAT INTELLIGENCE (VIRUSTOTAL API V3)');
    pushLine(`Threat Status: ${threatIntel.threatStatus || 'Unknown'} | VT Score: ${threatIntel.score != null ? `${threatIntel.score}/100` : 'Unknown'} | Ratio: ${threatIntel.detectionRatio || 'N/A'}`);
    if (threatIntel.stats) {
      pushLine(`Detections -> Malicious: ${threatIntel.stats.malicious}, Suspicious: ${threatIntel.stats.suspicious}, Harmless: ${threatIntel.stats.harmless}, Undetected: ${threatIntel.stats.undetected}`);
    }
    pushLine(`Reputation: ${threatIntel.reputation ?? 'N/A'} | Last Analysis: ${threatIntel.lastAnalysisDate || 'N/A'}`);
    if (combinedRisk) {
      pushLine(`Combined Risk Level: ${combinedRisk.overallRiskLevel}`);
    }
    pushLine(`Note: ${threatIntel.disclaimer || threatIntel.error || ''}`);
  }

  if (lhr?.categories) {
    pushHeading('7. SUPPORTING PERFORMANCE SUMMARY (GOOGLE LIGHTHOUSE)');
    const cats = lhr.categories;
    const toPct = (v) => (typeof v === 'number' ? `${Math.round(v * 100)}` : 'N/A');
    pushLine(
      `Performance: ${toPct(cats.performance?.score)} | Accessibility: ${toPct(cats.accessibility?.score)} | Best Practices: ${toPct(cats['best-practices']?.score)} | SEO: ${toPct(cats.seo?.score)}`
    );
  }

  // Paginate lines onto A4/Letter (612 x 792) pages
  const pages = [];
  let curStream = [];
  let y = 748;
  for (const item of lines) {
    const step = item.size + 5;
    if (y - step < 52) {
      pages.push(curStream.join('\n'));
      curStream = [];
      y = 748;
    }
    if (item.text) {
      const font = item.bold ? '/F2' : '/F1';
      curStream.push(`BT ${font} ${item.size} Tf 48 ${y} Td (${sanitizePdfText(item.text)}) Tj ET`);
    }
    y -= step;
  }
  if (curStream.length > 0 || pages.length === 0) {
    pages.push(curStream.join('\n'));
  }

  // Build PDF objects:
  // 1: Catalog, 2: Pages, 3: Font Regular (/F1), 4: Font Bold (/F2), then per page: Page obj + Content obj
  const objects = [];
  const pageIds = [];
  let nextObjId = 5;

  const pagePairs = pages.map((streamStr) => {
    const pageId = nextObjId++;
    const contentId = nextObjId++;
    pageIds.push(pageId);
    return { pageId, contentId, streamStr };
  });

  objects.push({ id: 1, body: '<< /Type /Catalog /Pages 2 0 R >>' });
  objects.push({ id: 2, body: `<< /Type /Pages /Kids [${pageIds.map((id) => `${id} 0 R`).join(' ')}] /Count ${pageIds.length} >>` });
  objects.push({ id: 3, body: '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>' });
  objects.push({ id: 4, body: '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>' });

  for (const p of pagePairs) {
    objects.push({
      id: p.pageId,
      body: `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents ${p.contentId} 0 R >>`,
    });
    const streamLen = Buffer.byteLength(p.streamStr, 'utf8');
    objects.push({
      id: p.contentId,
      body: `<< /Length ${streamLen} >>\nstream\n${p.streamStr}\nendstream`,
    });
  }

  const chunks = ['%PDF-1.4\n'];
  const offsets = [0];
  let byteOffset = Buffer.byteLength(chunks[0], 'utf8');

  for (const obj of objects) {
    offsets[obj.id] = byteOffset;
    const block = `${obj.id} 0 obj\n${obj.body}\nendobj\n`;
    chunks.push(block);
    byteOffset += Buffer.byteLength(block, 'utf8');
  }

  const xrefStart = byteOffset;
  let xref = `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`;
  for (let i = 1; i <= objects.length; i++) {
    xref += `${String(offsets[i]).padStart(10, '0')} 00000 n \n`;
  }
  const trailer = `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefStart}\n%%EOF\n`;
  chunks.push(xref, trailer);

  return Buffer.from(chunks.join(''), 'utf8');
}

module.exports = { generateSecurityPdfBuffer };
