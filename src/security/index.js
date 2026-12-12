const { validateTarget, safeFetchWithRedirects } = require('./url-validator');
const { analyzeSslTls } = require('./ssl-analyzer');
const { analyzeSecurityHeaders } = require('./headers-analyzer');
const { analyzeCookies } = require('./cookies-analyzer');
const { detectTechnologies } = require('./tech-detector');
const { analyzeMisconfigurations } = require('./misconfig-detector');
const { calculateSecurityScore } = require('./risk-scorer');

/**
 * Run all cybersecurity modules safely against a validated target URL.
 */
async function runSecurityAudit(rawUrl, options = {}) {
  const {
    allowPrivate = process.env.ALLOW_LOCAL_SCAN === 'true',
    allowInsecureTls = false,
    enableProbes = process.env.ENABLE_SAFE_PATH_PROBES !== 'false',
    ca,
    lookupFn,
    signal,
  } = options;

  const initialTarget = await validateTarget(rawUrl, { allowPrivate, lookupFn });

  let httpResult = null;
  let httpError = null;
  try {
    httpResult = await safeFetchWithRedirects(initialTarget.url, {
      allowPrivate,
      allowInsecureTls,
      lookupFn,
      signal,
    });
  } catch (err) {
    if (err.name === 'AbortError') throw err;
    httpError = err;
  }

  const effectiveTarget = httpResult ? httpResult.finalTarget : initialTarget;
  const isHttps = effectiveTarget.protocol === 'https:';

  const ssl = await analyzeSslTls(effectiveTarget, { ca, signal });

  let headersAnalysis;
  let cookiesAnalysis;
  let technologies;
  let misconfigurations;
  const extraFindings = [];

  if (httpResult) {
    headersAnalysis = analyzeSecurityHeaders(httpResult.headers, { isHttps });
    cookiesAnalysis = analyzeCookies(httpResult.headers['set-cookie'], { isHttps });
    technologies = detectTechnologies({
      headers: httpResult.headers,
      cookies: cookiesAnalysis.cookies,
      htmlBody: httpResult.body,
    });
    misconfigurations = await analyzeMisconfigurations({
      validatedTarget: effectiveTarget,
      headers: httpResult.headers,
      htmlBody: httpResult.body,
      redirectChain: httpResult.redirectChain,
      technologies,
      options: { allowPrivate, allowInsecureTls, lookupFn, signal, enableProbes },
    });
  } else {
    headersAnalysis = {
      summary: { total: 6, good: 0, weak: 0, missing: 0 },
      checks: [],
      findings: [],
      error: httpError ? httpError.message : 'Unable to fetch HTTP response',
      note: 'HTTP header checks could not run because the HTTP fetch did not complete.',
    };
    cookiesAnalysis = {
      totalCookies: 0,
      insecureCount: 0,
      cookies: [],
      findings: [],
      note: 'Cookie attribute checks could not run because the HTTP fetch did not complete.',
    };
    technologies = detectTechnologies({});
    misconfigurations = {
      directoryListing: false,
      mixedContent: { active: [], passive: [] },
      httpRedirectsToHttps: null,
      securityTxtPresent: false,
      probes: [],
      findings: [],
    };
    extraFindings.push({
      id: 'http-fetch-failed',
      category: 'HTTP Transport',
      title: 'HTTP response could not be retrieved securely',
      severity: 'Medium',
      description: `HTTP fetch failed: ${httpError ? httpError.message : 'Unknown error'}`,
      whyItMatters: 'Header, cookie, and misconfiguration checks could not be completed for the response.',
      recommendation: 'Verify the site responds cleanly over HTTPS with a valid certificate.',
      evidence: `Target: ${effectiveTarget.url}`,
    });
  }

  const allFindings = [
    ...ssl.findings,
    ...headersAnalysis.findings,
    ...cookiesAnalysis.findings,
    ...misconfigurations.findings,
    ...extraFindings,
  ];

  const scoring = calculateSecurityScore(allFindings);

  return {
    analyzedAt: new Date().toISOString(),
    requestedUrl: initialTarget.url,
    finalUrl: effectiveTarget.url,
    httpStatus: httpResult ? httpResult.statusCode : null,
    redirectChain: httpResult ? httpResult.redirectChain : [],
    score: scoring.score,
    rating: scoring.rating,
    tier: scoring.tier,
    totalDeduction: scoring.totalDeduction,
    scoringRules: scoring.scoringRules,
    severityCounts: scoring.severityCounts,
    disclaimer: scoring.disclaimer,
    ssl: {
      ...ssl,
      httpRedirectsToHttps: misconfigurations.httpRedirectsToHttps,
    },
    headers: headersAnalysis,
    cookies: cookiesAnalysis,
    technologies,
    misconfigurations,
    findings: scoring.findings,
  };
}

module.exports = { runSecurityAudit };
