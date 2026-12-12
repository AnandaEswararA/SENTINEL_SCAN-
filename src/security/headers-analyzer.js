/**
 * Module B: HTTP Security Headers Analyzer
 * Evaluates defense-in-depth HTTP response headers without claiming a missing header proves an exploit.
 */
function normalizeHeaders(rawHeaders = {}) {
  const out = {};
  for (const [k, v] of Object.entries(rawHeaders)) {
    out[k.toLowerCase()] = Array.isArray(v) ? v.join(', ') : String(v);
  }
  return out;
}

function analyzeSecurityHeaders(rawHeaders = {}, options = {}) {
  const { isHttps = true } = options;
  const h = normalizeHeaders(rawHeaders);

  const csp = h['content-security-policy'] || '';
  const hsts = h['strict-transport-security'] || '';
  const xcto = h['x-content-type-options'] || '';
  const xfo = h['x-frame-options'] || '';
  const referrer = h['referrer-policy'] || '';
  const permissions = h['permissions-policy'] || h['feature-policy'] || '';

  const checks = [];
  const findings = [];

  // 1. Content-Security-Policy
  {
    const purpose = 'Restricts which scripts, styles, frames, and network endpoints a browser may load, reducing XSS and injection impact.';
    const recommendation = "Define a strict Content-Security-Policy (e.g., default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self') without 'unsafe-inline' or 'unsafe-eval'.";
    if (!csp) {
      checks.push({
        name: 'Content-Security-Policy',
        present: false,
        value: null,
        status: 'missing',
        severity: 'Medium',
        purpose,
        risk: 'Without CSP, the browser has fewer built-in mitigations if an XSS or script-injection bug exists in the application.',
        recommendation,
      });
      findings.push({
        id: 'hdr-missing-csp',
        category: 'HTTP Headers',
        title: 'Missing Content-Security-Policy (CSP) header',
        severity: 'Medium',
        description: 'The response does not include a Content-Security-Policy header.',
        whyItMatters: 'CSP provides an important defense-in-depth layer against cross-site scripting (XSS) and unauthorized resource loading. (Its absence alone does not prove an XSS vulnerability.)',
        recommendation,
        technicalDetails: 'Header Content-Security-Policy not present in HTTP response.',
      });
    } else {
      const lowerCsp = csp.toLowerCase();
      const weakTokens = [];
      if (lowerCsp.includes("'unsafe-inline'")) weakTokens.push("'unsafe-inline'");
      if (lowerCsp.includes("'unsafe-eval'")) weakTokens.push("'unsafe-eval'");
      if (/(?:default-src|script-src)[^;]*\*/.test(lowerCsp)) weakTokens.push('wildcard (*)');

      const isWeak = weakTokens.length > 0;
      checks.push({
        name: 'Content-Security-Policy',
        present: true,
        value: csp.slice(0, 500),
        status: isWeak ? 'weak' : 'good',
        severity: isWeak ? 'Low' : 'Informational',
        purpose,
        risk: isWeak
          ? `Policy contains permissive directives (${weakTokens.join(', ')}), weakening script execution restrictions.`
          : 'No immediate permissive script directives detected.',
        recommendation: isWeak ? `Tighten CSP by replacing ${weakTokens.join(', ')} with nonces or hashes.` : 'Keep CSP up to date as assets evolve.',
      });
      if (isWeak) {
        findings.push({
          id: 'hdr-weak-csp',
          category: 'HTTP Headers',
          title: 'Permissive Content-Security-Policy directives detected',
          severity: 'Low',
          description: `CSP includes ${weakTokens.join(', ')}, which reduces protection against injected scripts.`,
          whyItMatters: "Directives like 'unsafe-inline' and 'unsafe-eval' allow inline or dynamically evaluated scripts to execute.",
          recommendation: 'Migrate inline scripts to external files or nonce/hash-based CSP rules.',
          technicalDetails: `CSP: ${csp.slice(0, 300)}`,
        });
      }
    }
  }

  // 2. Strict-Transport-Security (HSTS)
  {
    const purpose = 'Instructs browsers to only connect to the domain over HTTPS, preventing SSL-stripping downgrade attacks.';
    const recommendation = 'Set Strict-Transport-Security: max-age=31536000; includeSubDomains on all HTTPS responses.';
    if (!isHttps) {
      checks.push({
        name: 'Strict-Transport-Security',
        present: Boolean(hsts),
        value: hsts || null,
        status: hsts ? 'weak' : 'missing',
        severity: 'Medium',
        purpose,
        risk: 'Browsers ignore HSTS headers delivered over plain HTTP.',
        recommendation: 'Serve the site over HTTPS first, then send Strict-Transport-Security over HTTPS.',
      });
    } else if (!hsts) {
      checks.push({
        name: 'Strict-Transport-Security',
        present: false,
        value: null,
        status: 'missing',
        severity: 'Medium',
        purpose,
        risk: 'First-time or plain-HTTP requests could be intercepted before redirecting to HTTPS.',
        recommendation,
      });
      findings.push({
        id: 'hdr-missing-hsts',
        category: 'HTTP Headers',
        title: 'Missing Strict-Transport-Security (HSTS) header',
        severity: 'Medium',
        description: 'HTTPS response does not include Strict-Transport-Security.',
        whyItMatters: 'HSTS prevents protocol downgrade and cookie hijacking attacks on subsequent visits.',
        recommendation,
        technicalDetails: 'Header Strict-Transport-Security not present.',
      });
    } else {
      const maxAgeMatch = hsts.match(/max-age=(\d+)/i);
      const maxAge = maxAgeMatch ? Number(maxAgeMatch[1]) : 0;
      const isWeak = maxAge < 15552000; // < 180 days
      checks.push({
        name: 'Strict-Transport-Security',
        present: true,
        value: hsts.slice(0, 200),
        status: isWeak ? 'weak' : 'good',
        severity: isWeak ? 'Low' : 'Informational',
        purpose,
        risk: isWeak ? `HSTS max-age (${maxAge}s) is shorter than the recommended 6–12 months (15552000–31536000s).` : 'HSTS enforces HTTPS connections.',
        recommendation: isWeak ? 'Increase max-age to at least 31536000 (1 year) and add includeSubDomains if appropriate.' : 'Valid HSTS configuration.',
      });
      if (isWeak) {
        findings.push({
          id: 'hdr-weak-hsts',
          category: 'HTTP Headers',
          title: 'Short Strict-Transport-Security max-age',
          severity: 'Low',
          description: `HSTS max-age is ${maxAge} seconds, below the recommended 15552000 seconds.`,
          whyItMatters: 'A short max-age expires quickly, leaving returning visitors unprotected sooner.',
          recommendation: 'Set max-age=31536000; includeSubDomains.',
          technicalDetails: `Strict-Transport-Security: ${hsts}`,
        });
      }
    }
  }

  // 3. X-Content-Type-Options
  {
    const purpose = 'Prevents browsers from MIME-sniffing responses away from the declared Content-Type.';
    const recommendation = 'Set X-Content-Type-Options: nosniff on all responses.';
    const isGood = xcto.toLowerCase().trim() === 'nosniff';
    if (!xcto) {
      checks.push({
        name: 'X-Content-Type-Options',
        present: false,
        value: null,
        status: 'missing',
        severity: 'Low',
        purpose,
        risk: 'Without nosniff, browsers may interpret non-script files (such as user uploads) as executable JavaScript or CSS.',
        recommendation,
      });
      findings.push({
        id: 'hdr-missing-xcto',
        category: 'HTTP Headers',
        title: 'Missing X-Content-Type-Options header',
        severity: 'Low',
        description: 'The response does not specify X-Content-Type-Options: nosniff.',
        whyItMatters: 'MIME sniffing can turn benign static files into XSS vectors if attacker-controlled content is served.',
        recommendation,
        technicalDetails: 'Header X-Content-Type-Options not present.',
      });
    } else {
      checks.push({
        name: 'X-Content-Type-Options',
        present: true,
        value: xcto,
        status: isGood ? 'good' : 'weak',
        severity: isGood ? 'Informational' : 'Low',
        purpose,
        risk: isGood ? 'MIME sniffing is disabled.' : `Unexpected value "${xcto}"; expected "nosniff".`,
        recommendation: isGood ? 'Valid configuration.' : recommendation,
      });
      if (!isGood) {
        findings.push({
          id: 'hdr-weak-xcto',
          category: 'HTTP Headers',
          title: 'Invalid X-Content-Type-Options value',
          severity: 'Low',
          description: `Expected "nosniff", found "${xcto}".`,
          whyItMatters: 'Browsers only disable MIME sniffing when the exact value is "nosniff".',
          recommendation,
          technicalDetails: `X-Content-Type-Options: ${xcto}`,
        });
      }
    }
  }

  // 4. X-Frame-Options (also honors CSP frame-ancestors)
  {
    const hasCspFrameAncestors = /frame-ancestors\s+/i.test(csp);
    const purpose = 'Controls whether the page may be embedded in an <iframe>, protecting against clickjacking attacks.';
    const recommendation = 'Set X-Frame-Options: DENY (or SAMEORIGIN) and/or CSP frame-ancestors.';
    const validXfo = /^(deny|sameorigin)$/i.test(xfo.trim());

    if (!xfo && !hasCspFrameAncestors) {
      checks.push({
        name: 'X-Frame-Options',
        present: false,
        value: null,
        status: 'missing',
        severity: 'Low',
        purpose,
        risk: 'The page may be embeddable inside third-party frames, increasing clickjacking exposure if sensitive actions exist.',
        recommendation,
      });
      findings.push({
        id: 'hdr-missing-xfo',
        category: 'HTTP Headers',
        title: 'Missing clickjacking protection (X-Frame-Options / CSP frame-ancestors)',
        severity: 'Low',
        description: 'Neither X-Frame-Options nor CSP frame-ancestors is configured.',
        whyItMatters: 'Framing protections help prevent attackers from tricking users into clicking hidden UI elements.',
        recommendation,
        technicalDetails: 'No X-Frame-Options header and no frame-ancestors directive in CSP.',
      });
    } else if (!xfo && hasCspFrameAncestors) {
      checks.push({
        name: 'X-Frame-Options',
        present: false,
        value: 'Protected via CSP frame-ancestors',
        status: 'good',
        severity: 'Informational',
        purpose,
        risk: 'Modern browsers enforce CSP frame-ancestors.',
        recommendation: 'Optionally add X-Frame-Options: SAMEORIGIN for legacy browser compatibility.',
      });
    } else {
      checks.push({
        name: 'X-Frame-Options',
        present: true,
        value: xfo,
        status: validXfo || hasCspFrameAncestors ? 'good' : 'weak',
        severity: validXfo || hasCspFrameAncestors ? 'Informational' : 'Low',
        purpose,
        risk: validXfo ? 'Clickjacking protection is active.' : `Unrecognized X-Frame-Options value "${xfo}".`,
        recommendation: validXfo ? 'Valid configuration.' : recommendation,
      });
    }
  }

  // 5. Referrer-Policy
  {
    const purpose = 'Controls how much referrer URL information is sent when navigating away from your site.';
    const recommendation = 'Set Referrer-Policy: strict-origin-when-cross-origin (or no-referrer).';
    const unsafeRef = /^(unsafe-url|no-referrer-when-downgrade)$/i.test(referrer.trim());
    if (!referrer) {
      checks.push({
        name: 'Referrer-Policy',
        present: false,
        value: null,
        status: 'missing',
        severity: 'Low',
        purpose,
        risk: 'Browser defaults apply; URL query parameters or paths might leak in Referer headers depending on browser behavior.',
        recommendation,
      });
      findings.push({
        id: 'hdr-missing-referrer',
        category: 'HTTP Headers',
        title: 'Missing Referrer-Policy header',
        severity: 'Low',
        description: 'The response does not explicitly set a Referrer-Policy header.',
        whyItMatters: 'Explicitly setting Referrer-Policy prevents sensitive paths or query tokens in URLs from leaking to third parties.',
        recommendation,
        technicalDetails: 'Header Referrer-Policy not present.',
      });
    } else {
      checks.push({
        name: 'Referrer-Policy',
        present: true,
        value: referrer,
        status: unsafeRef ? 'weak' : 'good',
        severity: unsafeRef ? 'Low' : 'Informational',
        purpose,
        risk: unsafeRef ? `Policy "${referrer}" can leak full URL paths and query strings cross-origin.` : 'Referrer leakage is controlled.',
        recommendation: unsafeRef ? recommendation : 'Valid configuration.',
      });
      if (unsafeRef) {
        findings.push({
          id: 'hdr-weak-referrer',
          category: 'HTTP Headers',
          title: `Permissive Referrer-Policy (${referrer})`,
          severity: 'Low',
          description: `Referrer-Policy "${referrer}" sends full URLs to third-party origins.`,
          whyItMatters: 'Full URLs may contain session identifiers, search terms, or private paths.',
          recommendation,
          technicalDetails: `Referrer-Policy: ${referrer}`,
        });
      }
    }
  }

  // 6. Permissions-Policy
  {
    const purpose = 'Restricts access to sensitive browser features (camera, microphone, geolocation, payment) for the page and embedded frames.';
    const recommendation = 'Set Permissions-Policy: camera=(), microphone=(), geolocation=() to disable unused browser APIs.';
    if (!permissions) {
      checks.push({
        name: 'Permissions-Policy',
        present: false,
        value: null,
        status: 'missing',
        severity: 'Informational',
        purpose,
        risk: 'Browser feature restrictions are not explicitly locked down for third-party embeds.',
        recommendation,
      });
      findings.push({
        id: 'hdr-missing-permissions',
        category: 'HTTP Headers',
        title: 'Missing Permissions-Policy header',
        severity: 'Informational',
        description: 'No Permissions-Policy header was returned.',
        whyItMatters: 'Permissions-Policy reduces surface area by denying unused hardware/sensor APIs to embedded scripts and frames.',
        recommendation,
        technicalDetails: 'Header Permissions-Policy not present.',
      });
    } else {
      checks.push({
        name: 'Permissions-Policy',
        present: true,
        value: permissions.slice(0, 300),
        status: 'good',
        severity: 'Informational',
        purpose,
        risk: 'Feature restrictions are configured.',
        recommendation: 'Keep Permissions-Policy aligned with required features.',
      });
    }
  }

  const goodCount = checks.filter((c) => c.status === 'good').length;
  const weakCount = checks.filter((c) => c.status === 'weak').length;
  const missingCount = checks.filter((c) => c.status === 'missing').length;

  return {
    summary: {
      total: checks.length,
      good: goodCount,
      weak: weakCount,
      missing: missingCount,
    },
    checks,
    findings,
    note: 'Missing security headers indicate opportunities for defense-in-depth hardening and do not by themselves prove an exploitable vulnerability.',
  };
}

module.exports = { analyzeSecurityHeaders };
