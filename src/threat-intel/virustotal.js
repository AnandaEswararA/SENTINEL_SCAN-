const net = require('net');
const { parseAndValidateUrl, isPrivateOrLocalHostname, isBlockedIp } = require('../security/url-validator');

const VT_API_BASE = 'https://www.virustotal.com/api/v3';

const SENSITIVE_QUERY_KEYS = new Set([
  'token',
  'access_token',
  'id_token',
  'refresh_token',
  'auth',
  'authorization',
  'apikey',
  'api_key',
  'key',
  'secret',
  'password',
  'passwd',
  'pwd',
  'session',
  'sessionid',
  'sid',
  'jwt',
  'code',
  'signature',
  'sig',
  'private_key',
]);

function encodeVtUrlId(targetUrl) {
  return Buffer.from(String(targetUrl), 'utf8').toString('base64url');
}

/**
 * Checks whether a URL contains credentials, sensitive query parameters, or private data
 * that must never be sent to an external threat-intelligence service.
 */
function detectSensitiveUrlData(rawUrl) {
  const { parsedUrl } = parseAndValidateUrl(rawUrl);

  if (parsedUrl.username || parsedUrl.password) {
    return 'URL contains embedded credentials';
  }

  for (const [k, v] of parsedUrl.searchParams.entries()) {
    const key = k.toLowerCase();
    if (SENSITIVE_QUERY_KEYS.has(key)) {
      return `URL contains sensitive query parameter "${k}"`;
    }
    // Check JWT-like or long bearer-like token values in query params
    if (/^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/.test(v)) {
      return `URL query parameter "${k}" appears to contain a JWT token`;
    }
  }

  if (parsedUrl.hash && /(token|secret|password|key)=/i.test(parsedUrl.hash)) {
    return 'URL fragment appears to contain sensitive token data';
  }

  return null;
}

function classifyThreatStatus({ reportFound, malicious, suspicious }) {
  if (!reportFound) return 'Unknown';
  if (malicious > 0) return 'Malicious';
  if (suspicious > 0) return 'Suspicious';
  return 'No detections';
}

function getStatusExplanation(threatStatus) {
  switch (threatStatus) {
    case 'Malicious':
      return 'One or more security vendors flagged this URL as malicious. Treat as high risk and verify before visiting.';
    case 'Suspicious':
      return 'Some vendors flagged suspicious behavior, though none confirmed malicious classification.';
    case 'No detections':
      return 'No participating VirusTotal security engines flagged this URL in the latest recorded analysis. This does not guarantee the site is completely safe.';
    default:
      return 'Threat status could not be determined from VirusTotal (no existing report, private URL, or API unavailable).';
  }
}

function calculateThreatIntelScore({ reportFound, malicious = 0, suspicious = 0, reputation = null, communityVotes = null }) {
  if (!reportFound) return null;

  let score = 100;
  if (malicious > 0) {
    score = Math.max(0, 60 - malicious * 12 - suspicious * 5);
  } else if (suspicious > 0) {
    score = Math.max(30, 80 - suspicious * 10);
  } else {
    if (typeof reputation === 'number' && reputation < -10) {
      score -= Math.min(15, Math.abs(reputation) - 10);
    }
    if (communityVotes && communityVotes.malicious > communityVotes.harmless && communityVotes.malicious > 0) {
      score -= 10;
    }
  }

  return Math.max(0, Math.min(100, Math.round(score)));
}

function createVirusTotalService(options = {}) {
  const {
    apiBase = VT_API_BASE,
    fetchFn = fetch,
    timeoutMs = Number(process.env.VIRUSTOTAL_TIMEOUT_MS || 8000),
    cacheTtlMs = Number(process.env.VIRUSTOTAL_CACHE_TTL_MS || 15 * 60 * 1000),
    submitCooldownMs = Number(process.env.VIRUSTOTAL_SUBMIT_COOLDOWN_MS || 10 * 60 * 1000),
    getApiKey = () => (process.env.VIRUSTOTAL_API_KEY || '').trim(),
  } = options;

  const reportCache = new Map(); // key -> { expiresAt, value }
  const domainCache = new Map(); // domain -> { expiresAt, value }
  const submissionCooldown = new Map(); // url -> expiresAt

  function getCached(map, key) {
    const entry = map.get(key);
    if (!entry) return null;
    if (Date.now() > entry.expiresAt) {
      map.delete(key);
      return null;
    }
    return entry.value;
  }

  function setCached(map, key, value, ttlMs = cacheTtlMs) {
    if (map.size >= 250) {
      const oldestKey = map.keys().next().value;
      if (oldestKey) map.delete(oldestKey);
    }
    map.set(key, { expiresAt: Date.now() + ttlMs, value });
  }

  async function vtRequest(path, { method = 'GET', body = null, signal } = {}) {
    const apiKey = getApiKey();
    if (!apiKey) {
      return { ok: false, errorType: 'not_configured', statusCode: 0 };
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(new Error('VirusTotal timeout')), timeoutMs);

    const onCallerAbort = () => controller.abort(signal?.reason);
    if (signal) {
      if (signal.aborted) {
        clearTimeout(timer);
        const abortErr = new Error('Aborted');
        abortErr.name = 'AbortError';
        throw abortErr;
      }
      signal.addEventListener('abort', onCallerAbort, { once: true });
    }

    try {
      const headers = {
        'x-apikey': apiKey,
        Accept: 'application/json',
      };
      if (body) {
        headers['Content-Type'] = 'application/x-www-form-urlencoded';
      }

      const resp = await fetchFn(`${apiBase}${path}`, {
        method,
        headers,
        body,
        signal: controller.signal,
      });

      if (resp.status === 401 || resp.status === 403) {
        return { ok: false, errorType: 'invalid_api_key', statusCode: resp.status };
      }
      if (resp.status === 404) {
        return { ok: false, errorType: 'not_found', statusCode: 404 };
      }
      if (resp.status === 429) {
        return { ok: false, errorType: 'rate_limited', statusCode: 429 };
      }
      if (!resp.ok) {
        return { ok: false, errorType: 'unavailable', statusCode: resp.status };
      }

      const json = await resp.json();
      return { ok: true, statusCode: resp.status, data: json };
    } catch (err) {
      if (signal && signal.aborted) {
        const abortErr = new Error('Aborted');
        abortErr.name = 'AbortError';
        throw abortErr;
      }
      if (err.name === 'AbortError' || /timeout/i.test(err.message)) {
        return { ok: false, errorType: 'timeout', statusCode: 0 };
      }
      return { ok: false, errorType: 'unavailable', statusCode: 0, message: err.message };
    } finally {
      clearTimeout(timer);
      if (signal) signal.removeEventListener('abort', onCallerAbort);
    }
  }

  function buildErrorPayload(errorType, url) {
    const messages = {
      not_configured: 'VirusTotal API key is not configured (set VIRUSTOTAL_API_KEY in .env).',
      invalid_api_key: 'VirusTotal rejected the API key. Check VIRUSTOTAL_API_KEY configuration.',
      rate_limited: 'VirusTotal API rate limit reached. Please wait before querying again.',
      timeout: 'VirusTotal API request timed out.',
      unavailable: 'VirusTotal API service is currently unavailable.',
    };
    return {
      source: 'VirusTotal API v3',
      configured: errorType !== 'not_configured',
      available: false,
      reportFound: false,
      status: errorType,
      threatStatus: 'Unknown',
      statusExplanation: getStatusExplanation('Unknown'),
      score: null,
      requestedUrl: url,
      error: messages[errorType] || 'VirusTotal lookup failed.',
      disclaimer: 'External threat-intelligence lookup failed or is unavailable; SecurePage configuration results remain unaffected.',
    };
  }

  function formatDomainInfo(domainResp, hostname) {
    if (!domainResp || !domainResp.ok || !domainResp.data?.data?.attributes) {
      return null;
    }
    const attr = domainResp.data.data.attributes;
    const stats = attr.last_analysis_stats || {};
    return {
      domain: hostname,
      reputation: typeof attr.reputation === 'number' ? attr.reputation : null,
      categories: attr.categories || {},
      communityVotes: attr.total_votes
        ? { harmless: attr.total_votes.harmless || 0, malicious: attr.total_votes.malicious || 0 }
        : { harmless: 0, malicious: 0 },
      lastAnalysisDate: attr.last_analysis_date
        ? new Date(attr.last_analysis_date * 1000).toISOString()
        : null,
      stats: {
        malicious: stats.malicious || 0,
        suspicious: stats.suspicious || 0,
        harmless: stats.harmless || 0,
        undetected: stats.undetected || 0,
      },
      vtDomainUrl: `https://www.virustotal.com/gui/domain/${encodeURIComponent(hostname)}`,
    };
  }

  async function fetchDomainReport(hostname, { signal } = {}) {
    if (!hostname || net.isIP(hostname) || isPrivateOrLocalHostname(hostname)) {
      return null;
    }
    const cached = getCached(domainCache, hostname);
    if (cached) return cached;

    const resp = await vtRequest(`/domains/${encodeURIComponent(hostname)}`, { signal });
    const formatted = formatDomainInfo(resp, hostname);
    if (formatted) {
      setCached(domainCache, hostname, formatted);
    }
    return formatted;
  }

  function validateForExternalLookup(rawUrl) {
    const { parsedUrl } = parseAndValidateUrl(rawUrl);
    const host = parsedUrl.hostname.replace(/^\[|\]$/g, '');

    if (isPrivateOrLocalHostname(host) || (net.isIP(host) && isBlockedIp(host))) {
      return { blocked: true, reason: 'private_target', message: 'Local or private URLs are never sent to VirusTotal.' };
    }

    const sensitiveReason = detectSensitiveUrlData(parsedUrl.href);
    if (sensitiveReason) {
      return { blocked: true, reason: 'privacy_blocked', message: `${sensitiveReason}. Lookup blocked to protect privacy.` };
    }

    return { blocked: false, parsedUrl, hostname: host };
  }

  /**
   * Retrieve existing VirusTotal URL & domain report (read-only GET; never auto-submits).
   */
  async function lookupThreatIntelligence(rawUrl, { signal, bypassCache = false } = {}) {
    const check = validateForExternalLookup(rawUrl);
    if (check.blocked) {
      return {
        source: 'VirusTotal API v3',
        configured: Boolean(getApiKey()),
        available: false,
        reportFound: false,
        status: check.reason,
        threatStatus: 'Unknown',
        statusExplanation: check.message,
        score: null,
        requestedUrl: rawUrl,
        disclaimer: 'External threat-intelligence lookup was skipped due to privacy/SSRF policy.',
      };
    }

    if (!getApiKey()) {
      return buildErrorPayload('not_configured', check.parsedUrl.href);
    }

    const normalizedUrl = check.parsedUrl.href;
    if (!bypassCache) {
      const cached = getCached(reportCache, normalizedUrl);
      if (cached) {
        return { ...cached, cached: true };
      }
    }

    const urlId = encodeVtUrlId(normalizedUrl);
    const [urlResp, domainReport] = await Promise.all([
      vtRequest(`/urls/${urlId}`, { signal }),
      fetchDomainReport(check.hostname, { signal }),
    ]);

    if (!urlResp.ok) {
      if (urlResp.errorType === 'not_found') {
        const noReportPayload = {
          source: 'VirusTotal API v3',
          configured: true,
          available: true,
          reportFound: false,
          status: 'no_report',
          threatStatus: 'Unknown',
          statusExplanation: 'No existing VirusTotal report available for this URL.',
          score: null,
          requestedUrl: normalizedUrl,
          urlId,
          stats: null,
          detectionRatio: null,
          reputation: domainReport?.reputation ?? null,
          communityVotes: domainReport?.communityVotes ?? null,
          threatClassifications: [],
          categories: domainReport?.categories || {},
          lastAnalysisDate: domainReport?.lastAnalysisDate || null,
          domainReport,
          vtUrlReportLink: `https://www.virustotal.com/gui/url/${urlId}`,
          vtDomainReportLink: domainReport?.vtDomainUrl || null,
          canSubmitScan: true,
          submissionNotice: 'Submitting this URL sends it to VirusTotal API v3 and may add it to VirusTotal’s shared dataset.',
          cached: false,
          disclaimer: 'VirusTotal results represent external threat-intelligence data, not definitive proof that a website is safe or malicious.',
        };
        setCached(reportCache, normalizedUrl, noReportPayload, Math.min(cacheTtlMs, 5 * 60 * 1000));
        return noReportPayload;
      }
      return buildErrorPayload(urlResp.errorType, normalizedUrl);
    }

    const attr = urlResp.data?.data?.attributes || {};
    const rawStats = attr.last_analysis_stats || {};
    const malicious = rawStats.malicious || 0;
    const suspicious = rawStats.suspicious || 0;
    const harmless = rawStats.harmless || 0;
    const undetected = rawStats.undetected || 0;
    const totalEngines = malicious + suspicious + harmless + undetected;

    const threatStatus = classifyThreatStatus({ reportFound: true, malicious, suspicious });
    const reputation = typeof attr.reputation === 'number'
      ? attr.reputation
      : (domainReport?.reputation ?? null);

    const urlVotes = attr.total_votes
      ? { harmless: attr.total_votes.harmless || 0, malicious: attr.total_votes.malicious || 0 }
      : (domainReport?.communityVotes || { harmless: 0, malicious: 0 });

    const threatNames = Array.isArray(attr.threat_names) ? attr.threat_names : [];
    const categories = Object.keys(attr.categories || {}).length > 0
      ? attr.categories
      : (domainReport?.categories || {});

    const score = calculateThreatIntelScore({
      reportFound: true,
      malicious,
      suspicious,
      reputation,
      communityVotes: urlVotes,
    });

    const payload = {
      source: 'VirusTotal API v3',
      configured: true,
      available: true,
      reportFound: true,
      status: 'ok',
      threatStatus,
      statusExplanation: getStatusExplanation(threatStatus),
      score,
      requestedUrl: normalizedUrl,
      urlId,
      stats: {
        malicious,
        suspicious,
        harmless,
        undetected,
        timeout: rawStats.timeout || 0,
        totalEngines,
      },
      detectionRatio: `${malicious} / ${totalEngines}`,
      flaggedRatio: `${malicious + suspicious} / ${totalEngines}`,
      reputation,
      communityVotes: urlVotes,
      threatClassifications: threatNames,
      categories,
      tags: Array.isArray(attr.tags) ? attr.tags : [],
      lastAnalysisDate: attr.last_analysis_date
        ? new Date(attr.last_analysis_date * 1000).toISOString()
        : null,
      domainReport,
      vtUrlReportLink: `https://www.virustotal.com/gui/url/${urlId}`,
      vtDomainReportLink: domainReport?.vtDomainUrl || null,
      canSubmitScan: false,
      cached: false,
      disclaimer: 'VirusTotal results represent external threat-intelligence data, not proof that a website is safe or malicious.',
    };

    setCached(reportCache, normalizedUrl, payload);
    return payload;
  }

  /**
   * Explicitly submit a URL to POST /api/v3/urls when user clicks "Scan URL" and accepts sharing notice.
   */
  async function submitUrlForAnalysis(rawUrl, { confirmShare = false, signal } = {}) {
    if (!confirmShare) {
      throw new Error('Explicit user confirmation is required before submitting a URL to VirusTotal.');
    }

    const check = validateForExternalLookup(rawUrl);
    if (check.blocked) {
      throw new Error(check.message);
    }

    if (!getApiKey()) {
      return buildErrorPayload('not_configured', check.parsedUrl.href);
    }

    const normalizedUrl = check.parsedUrl.href;
    const cooldownExp = submissionCooldown.get(normalizedUrl);
    if (cooldownExp && Date.now() < cooldownExp) {
      return {
        submitted: false,
        status: 'duplicate_prevented',
        message: 'This URL was recently submitted to VirusTotal. Please check the existing analysis status instead of resubmitting.',
      };
    }

    const formBody = new URLSearchParams({ url: normalizedUrl }).toString();
    const resp = await vtRequest('/urls', { method: 'POST', body: formBody, signal });
    if (!resp.ok) {
      return buildErrorPayload(resp.errorType, normalizedUrl);
    }

    submissionCooldown.set(normalizedUrl, Date.now() + submitCooldownMs);
    reportCache.delete(normalizedUrl);

    const analysisId = resp.data?.data?.id || null;
    return {
      submitted: true,
      status: 'submitted',
      analysisId,
      requestedUrl: normalizedUrl,
      urlId: encodeVtUrlId(normalizedUrl),
      message: 'URL submitted to VirusTotal for analysis.',
    };
  }

  /**
   * Poll GET /api/v3/analyses/{id} for submission status.
   */
  async function getAnalysisStatus(analysisId, { targetUrl = null, signal } = {}) {
    if (!analysisId) {
      throw new Error('Analysis ID is required');
    }
    if (!getApiKey()) {
      return buildErrorPayload('not_configured', targetUrl || '');
    }

    const resp = await vtRequest(`/analyses/${encodeURIComponent(analysisId)}`, { signal });
    if (!resp.ok) {
      return buildErrorPayload(resp.errorType, targetUrl || '');
    }

    const attr = resp.data?.data?.attributes || {};
    const status = attr.status || 'unknown';
    const stats = attr.stats || {};

    if (status === 'completed' && targetUrl) {
      reportCache.delete(targetUrl);
    }

    return {
      ok: true,
      analysisId,
      analysisStatus: status, // 'queued' | 'in-progress' | 'completed'
      stats: {
        malicious: stats.malicious || 0,
        suspicious: stats.suspicious || 0,
        harmless: stats.harmless || 0,
        undetected: stats.undetected || 0,
      },
      date: attr.date ? new Date(attr.date * 1000).toISOString() : null,
    };
  }

  function clearCaches() {
    reportCache.clear();
    domainCache.clear();
    submissionCooldown.clear();
  }

  return {
    lookupThreatIntelligence,
    submitUrlForAnalysis,
    getAnalysisStatus,
    clearCaches,
    encodeVtUrlId,
    detectSensitiveUrlData,
  };
}

module.exports = {
  createVirusTotalService,
  encodeVtUrlId,
  detectSensitiveUrlData,
  classifyThreatStatus,
  calculateThreatIntelScore,
};
