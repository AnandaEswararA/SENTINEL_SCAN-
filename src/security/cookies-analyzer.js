/**
 * Module C: Cookie Security Analyzer
 * Inspects Set-Cookie attributes ONLY. Never stores, logs, or returns cookie values.
 */
const SESSION_NAME_HINT = /(sess|sid|auth|token|jwt|csrf|xsrf|login|user|account)/i;

function parseSetCookieAttributes(rawHeader) {
  const parts = String(rawHeader || '').split(';');
  const nameValuePart = (parts[0] || '').trim();
  const eqIndex = nameValuePart.indexOf('=');
  const name = eqIndex > 0 ? nameValuePart.slice(0, eqIndex).trim() : nameValuePart;
  // Intentionally discard the cookie value immediately — never store or expose it.

  let secure = false;
  let httpOnly = false;
  let sameSite = null;
  let expires = null;
  let maxAge = null;
  let path = null;
  let domain = null;

  for (let i = 1; i < parts.length; i++) {
    const attr = parts[i].trim();
    if (!attr) continue;
    const attrEq = attr.indexOf('=');
    const key = (attrEq > -1 ? attr.slice(0, attrEq) : attr).trim().toLowerCase();
    const val = attrEq > -1 ? attr.slice(attrEq + 1).trim() : '';

    if (key === 'secure') secure = true;
    else if (key === 'httponly') httpOnly = true;
    else if (key === 'samesite') sameSite = val || 'Unspecified';
    else if (key === 'expires') expires = val || null;
    else if (key === 'max-age') maxAge = val || null;
    else if (key === 'path') path = val || null;
    else if (key === 'domain') domain = val || null;
  }

  const isSessionCookie = !expires && maxAge === null;
  const expirationLabel = isSessionCookie
    ? 'Session'
    : (maxAge !== null ? `Max-Age=${maxAge}s` : `Expires: ${expires}`);

  return {
    name: name || '(unnamed)',
    isSessionCookie,
    expiration: expirationLabel,
    secure,
    httpOnly,
    sameSite: sameSite || 'Missing',
    path: path || '/',
    domain: domain || 'Host-only',
  };
}

function analyzeCookies(setCookieHeader, options = {}) {
  const { isHttps = true } = options;
  const rawList = Array.isArray(setCookieHeader)
    ? setCookieHeader
    : (setCookieHeader ? [setCookieHeader] : []);

  const cookies = [];
  const findings = [];

  for (const raw of rawList) {
    const parsed = parseSetCookieAttributes(raw);
    const isLikelySensitive = parsed.isSessionCookie || SESSION_NAME_HINT.test(parsed.name);
    const issues = [];

    if (isHttps && !parsed.secure) {
      issues.push('Missing Secure');
      findings.push({
        id: `cookie-no-secure-${parsed.name}`,
        category: 'Cookie Security',
        title: `Cookie "${parsed.name}" missing Secure attribute`,
        severity: isLikelySensitive ? 'High' : 'Medium',
        description: `The cookie "${parsed.name}" was set over HTTPS without the Secure flag.`,
        whyItMatters: 'Without the Secure attribute, a browser may transmit the cookie over unencrypted HTTP if any HTTP request occurs.',
        recommendation: `Add the Secure attribute to cookie "${parsed.name}".`,
        technicalDetails: `Cookie: ${parsed.name}, Type: ${parsed.isSessionCookie ? 'Session' : 'Persistent'}, Attributes: Secure=false, HttpOnly=${parsed.httpOnly}, SameSite=${parsed.sameSite}`,
      });
    } else if (!isHttps && !parsed.secure) {
      issues.push('Missing Secure (HTTP)');
    }

    if (!parsed.httpOnly) {
      issues.push('Missing HttpOnly');
      findings.push({
        id: `cookie-no-httponly-${parsed.name}`,
        category: 'Cookie Security',
        title: `Cookie "${parsed.name}" missing HttpOnly attribute`,
        severity: isLikelySensitive ? 'Medium' : 'Low',
        description: `The cookie "${parsed.name}" is accessible to client-side JavaScript (document.cookie).`,
        whyItMatters: 'If an XSS issue exists, JavaScript can read cookies that lack the HttpOnly flag.',
        recommendation: `Set HttpOnly on "${parsed.name}" unless client-side JavaScript legitimately requires reading it.`,
        technicalDetails: `Cookie: ${parsed.name}, HttpOnly=false, SameSite=${parsed.sameSite}`,
      });
    }

    if (parsed.sameSite === 'Missing') {
      issues.push('Missing SameSite');
      findings.push({
        id: `cookie-no-samesite-${parsed.name}`,
        category: 'Cookie Security',
        title: `Cookie "${parsed.name}" missing SameSite attribute`,
        severity: 'Low',
        description: `The cookie "${parsed.name}" does not explicitly declare a SameSite policy.`,
        whyItMatters: 'Explicitly setting SameSite=Lax or SameSite=Strict helps mitigate Cross-Site Request Forgery (CSRF) across browsers.',
        recommendation: `Set SameSite=Lax (or SameSite=Strict for sensitive actions) on "${parsed.name}".`,
        technicalDetails: `Cookie: ${parsed.name}, SameSite=Missing`,
      });
    } else if (parsed.sameSite.toLowerCase() === 'none' && !parsed.secure) {
      issues.push('SameSite=None without Secure');
      findings.push({
        id: `cookie-samesite-none-insecure-${parsed.name}`,
        category: 'Cookie Security',
        title: `Cookie "${parsed.name}" uses SameSite=None without Secure`,
        severity: 'Medium',
        description: `SameSite=None cookies require the Secure attribute in modern browsers.`,
        whyItMatters: 'Browsers reject SameSite=None cookies unless Secure is also set, and cross-site cookies without TLS risk interception.',
        recommendation: `Either add Secure to "${parsed.name}" or switch to SameSite=Lax.`,
        technicalDetails: `Cookie: ${parsed.name}, SameSite=None, Secure=false`,
      });
    }

    cookies.push({
      ...parsed,
      isLikelySensitive,
      issues,
      status: issues.length === 0 ? 'good' : (isLikelySensitive && !parsed.secure ? 'warning' : 'needs-improvement'),
    });
  }

  return {
    totalCookies: cookies.length,
    insecureCount: cookies.filter((c) => c.issues.length > 0).length,
    cookies,
    findings,
    note: 'Only cookie attribute metadata is analyzed; actual cookie values are discarded and never stored or exposed.',
  };
}

module.exports = { analyzeCookies, parseSetCookieAttributes };
