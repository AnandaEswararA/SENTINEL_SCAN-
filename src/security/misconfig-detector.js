const { safeFetchWithRedirects } = require('./url-validator');

/**
 * Module F: Safe, Non-Destructive Security Misconfiguration Detection
 */
function detectMixedContent(htmlBody, isHttps) {
  if (!isHttps || !htmlBody) return { active: [], passive: [] };
  const sample = String(htmlBody).slice(0, 250000);

  const active = [];
  const passive = [];

  const activePatterns = [
    /<script[^>]+src=["'](http:\/\/[^"']+)["']/gi,
    /<link[^>]+rel=["'][^"']*stylesheet[^"']*["'][^>]+href=["'](http:\/\/[^"']+)["']/gi,
    /<iframe[^>]+src=["'](http:\/\/[^"']+)["']/gi,
    /<form[^>]+action=["'](http:\/\/[^"']+)["']/gi,
  ];
  const passivePatterns = [
    /<img[^>]+src=["'](http:\/\/[^"']+)["']/gi,
    /<video[^>]+src=["'](http:\/\/[^"']+)["']/gi,
    /<audio[^>]+src=["'](http:\/\/[^"']+)["']/gi,
  ];

  for (const re of activePatterns) {
    let m;
    while ((m = re.exec(sample)) !== null && active.length < 10) {
      if (!active.includes(m[1])) active.push(m[1]);
    }
  }
  for (const re of passivePatterns) {
    let m;
    while ((m = re.exec(sample)) !== null && passive.length < 10) {
      if (!passive.includes(m[1])) passive.push(m[1]);
    }
  }

  return { active, passive };
}

function detectDirectoryListing(htmlBody) {
  const sample = String(htmlBody || '').slice(0, 50000);
  const hasIndexTitle = /<title>\s*Index of \//i.test(sample);
  const hasIndexHeading = /<h1[^>]*>\s*Index of \//i.test(sample);
  const hasParentDir = /Parent Directory/i.test(sample);
  return (hasIndexTitle || hasIndexHeading) && hasParentDir;
}

async function checkHttpToHttpsRedirect(validatedTarget, options = {}) {
  if (validatedTarget.protocol !== 'https:' || (validatedTarget.port && validatedTarget.port !== 443)) {
    return { checked: false, redirectsToHttps: null, statusCode: null, location: null };
  }

  const httpUrl = `http://${validatedTarget.hostname}/`;
  try {
    const res = await safeFetchWithRedirects(httpUrl, {
      method: 'HEAD',
      maxRedirects: 0, // inspect the first response hop only
      timeoutMs: 5000,
      allowPrivate: options.allowPrivate,
      lookupFn: options.lookupFn,
      signal: options.signal,
    });
    const status = res.statusCode;
    const loc = res.headers?.location || '';
    const isRedirect = [301, 302, 303, 307, 308].includes(status);
    const redirectsToHttps = isRedirect && /^https:\/\//i.test(new URL(loc, httpUrl).href);
    return {
      checked: true,
      redirectsToHttps,
      statusCode: status,
      location: loc || null,
    };
  } catch (err) {
    if (err.name === 'AbortError') throw err;
    return { checked: true, redirectsToHttps: null, statusCode: null, error: err.message };
  }
}

/**
 * Safe, HEAD-only status check on a tiny fixed list of common diagnostic/metadata paths.
 * Never downloads or reads response bodies.
 */
async function probeSafeMetadataPaths(validatedTarget, options = {}) {
  const { allowPrivate, allowInsecureTls, lookupFn, signal, enableProbes = true } = options;
  if (!enableProbes) return [];

  const paths = [
    { path: '/.well-known/security.txt', kind: 'security-txt', label: 'security.txt contact policy' },
    { path: '/.git/HEAD', kind: 'sensitive-vcs', label: 'Exposed .git/HEAD metadata' },
    { path: '/server-status', kind: 'diagnostic-endpoint', label: 'Exposed Apache /server-status endpoint' },
  ];

  const origin = `${validatedTarget.protocol}//${validatedTarget.hostname}${
    validatedTarget.port && ![80, 443].includes(validatedTarget.port) ? `:${validatedTarget.port}` : ''
  }`;

  const results = [];
  for (const item of paths) {
    if (signal && signal.aborted) break;
    try {
      const r = await safeFetchWithRedirects(`${origin}${item.path}`, {
        method: 'HEAD',
        maxRedirects: 1,
        timeoutMs: 3500,
        allowPrivate,
        allowInsecureTls,
        lookupFn,
        signal,
      });
      const ct = String(r.headers?.['content-type'] || '').toLowerCase();
      // Ignore HTML catch-all SPA fallback responses (common false positive on SPAs)
      const isHtmlFallback = ct.includes('text/html') && item.kind === 'sensitive-vcs';
      results.push({
        path: item.path,
        kind: item.kind,
        label: item.label,
        statusCode: r.statusCode,
        contentType: ct || null,
        accessible: r.statusCode === 200 && !isHtmlFallback,
      });
    } catch (err) {
      if (err.name === 'AbortError') throw err;
      results.push({
        path: item.path,
        kind: item.kind,
        label: item.label,
        statusCode: null,
        accessible: false,
      });
    }
  }
  return results;
}

async function analyzeMisconfigurations({
  validatedTarget,
  headers = {},
  htmlBody = '',
  redirectChain = [],
  technologies = {},
  options = {},
}) {
  const isHttps = validatedTarget.protocol === 'https:';
  const findings = [];

  // 1. Directory Listing Exposure
  const directoryListing = detectDirectoryListing(htmlBody);
  if (directoryListing) {
    findings.push({
      id: 'misconfig-directory-listing',
      category: 'Misconfiguration',
      title: 'Web server directory listing appears enabled',
      severity: 'Medium',
      description: 'The HTTP response displays an "Index of /" directory listing.',
      whyItMatters: 'Directory indexing exposes filenames, backup files, and application layout to any visitor.',
      recommendation: 'Disable automatic directory indexing in the web server configuration.',
      evidence: 'HTML contains "Index of /" and "Parent Directory" markers.',
    });
  }

  // 2. Mixed-Content Indicators
  const mixedContent = detectMixedContent(htmlBody, isHttps);
  if (mixedContent.active.length > 0) {
    findings.push({
      id: 'misconfig-mixed-content-active',
      category: 'Misconfiguration',
      title: `Active mixed-content indicator (${mixedContent.active.length} http:// resource(s))`,
      severity: 'Medium',
      description: 'The HTTPS page references scripts, stylesheets, iframes, or form actions over plain HTTP.',
      whyItMatters: 'Active mixed content allows network attackers to tamper with page scripts or intercept submitted forms; modern browsers block these resources.',
      recommendation: 'Update all subresource and form action URLs to use https://.',
      evidence: mixedContent.active.slice(0, 3).join(', '),
    });
  } else if (mixedContent.passive.length > 0) {
    findings.push({
      id: 'misconfig-mixed-content-passive',
      category: 'Misconfiguration',
      title: `Passive mixed-content indicator (${mixedContent.passive.length} http:// media URL(s))`,
      severity: 'Low',
      description: 'The HTTPS page references images or media over plain HTTP.',
      whyItMatters: 'Passive mixed content weakens HTTPS transport integrity and triggers browser warnings.',
      recommendation: 'Serve all embedded images and media over HTTPS.',
      evidence: mixedContent.passive.slice(0, 3).join(', '),
    });
  }

  // 3. Unnecessary Server / Technology Version Disclosure
  const exposedVersions = technologies.exposedVersions || [];
  if (exposedVersions.length > 0) {
    const hasOutdatedHint = exposedVersions.some((v) => v.outdatedHint);
    const evidenceStr = exposedVersions
      .map((v) => `${v.header}: ${v.product}${v.version ? `/${v.version}` : ''}`)
      .join('; ');
    findings.push({
      id: 'misconfig-server-disclosure',
      category: 'Technology Disclosure',
      title: hasOutdatedHint
        ? 'Exposed server/framework version headers (outdated version indicator)'
        : 'Unnecessary server/framework version disclosure in response headers',
      severity: hasOutdatedHint ? 'Medium' : 'Low',
      description: 'HTTP response headers reveal specific server or runtime software details.',
      whyItMatters: 'Advertising exact software versions assists automated scanners in targeting version-specific weaknesses.',
      recommendation: 'Suppress detailed Server, X-Powered-By, and X-AspNet-Version headers in production.',
      evidence: evidenceStr,
    });
  }

  // 4. Insecure Redirect Behavior (HTTPS -> HTTP downgrade)
  const downgradeHops = redirectChain.filter(
    (hop) => /^https:/i.test(hop.url) && /^http:/i.test(hop.location || '')
  );
  if (downgradeHops.length > 0) {
    findings.push({
      id: 'misconfig-downgrade-redirect',
      category: 'Misconfiguration',
      title: 'Insecure HTTPS-to-HTTP downgrade redirect detected',
      severity: 'High',
      description: 'An HTTPS URL redirected to an unencrypted HTTP destination.',
      whyItMatters: 'Redirecting from HTTPS back to HTTP strips transport encryption and exposes cookies or content to interception.',
      recommendation: 'Configure all server and application redirects to preserve HTTPS.',
      evidence: `${downgradeHops[0].url} -> ${downgradeHops[0].location}`,
    });
  }

  // 5. HTTP -> HTTPS Redirection Check
  const httpRedirectCheck = await checkHttpToHttpsRedirect(validatedTarget, options);
  if (httpRedirectCheck.checked && httpRedirectCheck.redirectsToHttps === false && httpRedirectCheck.statusCode === 200) {
    findings.push({
      id: 'misconfig-no-http-redirect',
      category: 'Misconfiguration',
      title: 'Plain HTTP does not redirect to HTTPS',
      severity: 'Medium',
      description: `http://${validatedTarget.hostname}/ returned HTTP ${httpRedirectCheck.statusCode} instead of redirecting to HTTPS.`,
      whyItMatters: 'Users typing the domain without https:// may initially connect over unencrypted HTTP.',
      recommendation: 'Configure port 80 to return a 301/308 redirect to https://.',
      evidence: `HEAD http://${validatedTarget.hostname}/ -> HTTP ${httpRedirectCheck.statusCode}`,
    });
  }

  // 6. Safe HEAD-only Metadata / Diagnostic Endpoint Check
  const probes = await probeSafeMetadataPaths(validatedTarget, options);
  for (const p of probes) {
    if (p.accessible && (p.kind === 'sensitive-vcs' || p.kind === 'diagnostic-endpoint')) {
      findings.push({
        id: `misconfig-exposed-endpoint-${p.kind}`,
        category: 'Misconfiguration',
        title: p.label,
        severity: p.kind === 'sensitive-vcs' ? 'High' : 'Medium',
        description: `Safe HEAD check to ${p.path} returned HTTP ${p.statusCode} (${p.contentType || 'unknown content-type'}).`,
        whyItMatters: 'Exposed version control metadata or diagnostic status pages can leak internal paths, repository metadata, or active request details.',
        recommendation: `Block external HTTP access to ${p.path} (return 403 or 404).`,
        evidence: `HEAD ${p.path} -> HTTP ${p.statusCode}`,
      });
    }
  }

  const securityTxt = probes.find((p) => p.kind === 'security-txt');

  return {
    directoryListing,
    mixedContent,
    httpRedirectsToHttps: httpRedirectCheck.redirectsToHttps,
    httpRedirectStatus: httpRedirectCheck.statusCode,
    securityTxtPresent: Boolean(securityTxt?.accessible),
    probes,
    findings,
  };
}

module.exports = {
  analyzeMisconfigurations,
  detectMixedContent,
  detectDirectoryListing,
};
