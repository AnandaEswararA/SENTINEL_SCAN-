const test = require('node:test');
const assert = require('node:assert/strict');

const { createVirusTotalService, encodeVtUrlId } = require('../src/threat-intel/virustotal');
const { buildCombinedRiskSummary } = require('../src/security/combined-risk');

function makeJsonResp(status, body) {
  return {
    status,
    ok: status >= 200 && status < 300,
    async json() {
      return body;
    },
  };
}

test('VirusTotal service retrieves existing URL + domain report, caches results, and never leaks API key', async () => {
  const secretKey = 'VT_SUPER_SECRET_KEY_12345';
  const calls = [];

  const vt = createVirusTotalService({
    getApiKey: () => secretKey,
    fetchFn: async (url, init) => {
      calls.push({ url, method: init.method, apiKeyHeader: init.headers['x-apikey'] });
      if (url.includes('/api/v3/urls/')) {
        return makeJsonResp(200, {
          data: {
            attributes: {
              last_analysis_stats: { malicious: 0, suspicious: 0, harmless: 82, undetected: 12, timeout: 0 },
              reputation: 15,
              total_votes: { harmless: 10, malicious: 1 },
              categories: { Forcepoint: 'technology' },
              threat_names: [],
              last_analysis_date: 1733572800,
            },
          },
        });
      }
      if (url.includes('/api/v3/domains/example.com')) {
        return makeJsonResp(200, {
          data: {
            attributes: {
              reputation: 25,
              categories: { BitDefender: 'business' },
              total_votes: { harmless: 20, malicious: 0 },
              last_analysis_date: 1733572800,
              last_analysis_stats: { malicious: 0, suspicious: 0, harmless: 90, undetected: 5 },
            },
          },
        });
      }
      throw new Error('Unexpected URL: ' + url);
    },
  });

  const res = await vt.lookupThreatIntelligence('https://example.com/');
  assert.equal(res.reportFound, true);
  assert.equal(res.threatStatus, 'No detections');
  assert.equal(res.detectionRatio, '0 / 94');
  assert.equal(res.score, 100);
  assert.equal(res.reputation, 15);
  assert.equal(res.domainReport.reputation, 25);
  assert.equal(res.vtUrlReportLink, `https://www.virustotal.com/gui/url/${encodeVtUrlId('https://example.com/')}`);
  assert.equal(calls.every((c) => c.apiKeyHeader === secretKey), true);
  assert.equal(JSON.stringify(res).includes(secretKey), false);

  // Second lookup must hit cache without calling fetchFn again
  const prevCalls = calls.length;
  const cachedRes = await vt.lookupThreatIntelligence('https://example.com/');
  assert.equal(cachedRes.cached, true);
  assert.equal(calls.length, prevCalls);
});

test('VirusTotal service classifies Malicious and Suspicious detections properly', async () => {
  const vtMal = createVirusTotalService({
    getApiKey: () => 'test-key',
    fetchFn: async (url) => {
      if (url.includes('/urls/')) {
        return makeJsonResp(200, {
          data: {
            attributes: {
              last_analysis_stats: { malicious: 3, suspicious: 1, harmless: 70, undetected: 21 },
              reputation: -40,
              threat_names: ['phishing'],
              last_analysis_date: 1733572800,
            },
          },
        });
      }
      return makeJsonResp(404, {});
    },
  });

  const malRes = await vtMal.lookupThreatIntelligence('https://bad.example/');
  assert.equal(malRes.threatStatus, 'Malicious');
  assert.equal(malRes.detectionRatio, '3 / 95');
  assert.equal(malRes.stats.malicious, 3);
  assert.equal(malRes.stats.suspicious, 1);
  assert.ok(malRes.score < 30);

  const vtSusp = createVirusTotalService({
    getApiKey: () => 'test-key',
    fetchFn: async (url) => {
      if (url.includes('/urls/')) {
        return makeJsonResp(200, {
          data: {
            attributes: {
              last_analysis_stats: { malicious: 0, suspicious: 2, harmless: 80, undetected: 10 },
            },
          },
        });
      }
      return makeJsonResp(404, {});
    },
  });

  const suspRes = await vtSusp.lookupThreatIntelligence('https://warn.example/');
  assert.equal(suspRes.threatStatus, 'Suspicious');
  assert.equal(suspRes.score, 60);
});

test('VirusTotal service handles no-report (404), URL submission, duplicate prevention, and analysis status polling', async () => {
  let postCount = 0;
  const vt = createVirusTotalService({
    getApiKey: () => 'test-key',
    fetchFn: async (url, init) => {
      if (init.method === 'GET' && url.includes('/urls/')) return makeJsonResp(404, {});
      if (init.method === 'GET' && url.includes('/domains/')) return makeJsonResp(404, {});
      if (init.method === 'POST' && url.endsWith('/api/v3/urls')) {
        postCount += 1;
        return makeJsonResp(200, { data: { id: 'u-analysis-123' } });
      }
      if (init.method === 'GET' && url.includes('/analyses/u-analysis-123')) {
        return makeJsonResp(200, {
          data: {
            attributes: {
              status: 'completed',
              stats: { malicious: 0, suspicious: 0, harmless: 88, undetected: 4 },
              date: 1733572800,
            },
          },
        });
      }
      return makeJsonResp(500, {});
    },
  });

  const noRep = await vt.lookupThreatIntelligence('https://new-site.example/');
  assert.equal(noRep.status, 'no_report');
  assert.equal(noRep.reportFound, false);
  assert.equal(noRep.threatStatus, 'Unknown');
  assert.equal(noRep.canSubmitScan, true);
  assert.equal(noRep.score, null);

  // Cannot submit without explicit confirmShare: true
  await assert.rejects(() => vt.submitUrlForAnalysis('https://new-site.example/', { confirmShare: false }), /confirmation/i);

  const sub1 = await vt.submitUrlForAnalysis('https://new-site.example/', { confirmShare: true });
  assert.equal(sub1.submitted, true);
  assert.equal(sub1.analysisId, 'u-analysis-123');
  assert.equal(postCount, 1);

  // Duplicate submission guard prevents immediate re-submission
  const sub2 = await vt.submitUrlForAnalysis('https://new-site.example/', { confirmShare: true });
  assert.equal(sub2.submitted, false);
  assert.equal(sub2.status, 'duplicate_prevented');
  assert.equal(postCount, 1);

  const statusRes = await vt.getAnalysisStatus('u-analysis-123', { targetUrl: 'https://new-site.example/' });
  assert.equal(statusRes.ok, true);
  assert.equal(statusRes.analysisStatus, 'completed');
  assert.equal(statusRes.stats.harmless, 88);
});

test('VirusTotal service handles invalid API key, rate limits, timeouts, unavailable service, and sensitive URLs', async () => {
  const secretKey = 'DO_NOT_EXPOSE_THIS_VT_KEY';

  const vt401 = createVirusTotalService({
    getApiKey: () => secretKey,
    fetchFn: async () => makeJsonResp(401, { error: { message: 'Wrong API key' } }),
  });
  const res401 = await vt401.lookupThreatIntelligence('https://example.com/');
  assert.equal(res401.status, 'invalid_api_key');
  assert.equal(res401.threatStatus, 'Unknown');
  assert.equal(JSON.stringify(res401).includes(secretKey), false);

  const vt429 = createVirusTotalService({
    getApiKey: () => secretKey,
    fetchFn: async () => makeJsonResp(429, {}),
  });
  const res429 = await vt429.lookupThreatIntelligence('https://example.com/');
  assert.equal(res429.status, 'rate_limited');

  const vtTimeout = createVirusTotalService({
    getApiKey: () => secretKey,
    timeoutMs: 25,
    fetchFn: async (_url, init) =>
      new Promise((_, reject) => {
        init.signal.addEventListener('abort', () => {
          const e = new Error('Aborted');
          e.name = 'AbortError';
          reject(e);
        });
      }),
  });
  const resTimeout = await vtTimeout.lookupThreatIntelligence('https://example.com/');
  assert.equal(resTimeout.status, 'timeout');

  const vtDown = createVirusTotalService({
    getApiKey: () => secretKey,
    fetchFn: async () => makeJsonResp(503, {}),
  });
  const resDown = await vtDown.lookupThreatIntelligence('https://example.com/');
  assert.equal(resDown.status, 'unavailable');

  // Privacy guard: block URLs containing tokens, passwords, or local targets
  const privRes = await vtDown.lookupThreatIntelligence('https://example.com/reset?token=secret123');
  assert.equal(privRes.status, 'privacy_blocked');
  const localRes = await vtDown.lookupThreatIntelligence('http://127.0.0.1:3000/');
  assert.equal(localRes.status, 'private_target');
});

test('buildCombinedRiskSummary keeps Configuration, Threat Intel, and Performance scores separate', () => {
  const summary = buildCombinedRiskSummary({
    security: { score: 88, rating: 'Good' },
    threatIntel: { threatStatus: 'Malicious', score: 24, stats: { malicious: 3 } },
    lhr: { categories: { performance: { score: 0.99 } } },
  });

  assert.equal(summary.separateScores.configurationSecurity, 88);
  assert.equal(summary.separateScores.threatIntelligence, 24);
  assert.equal(summary.separateScores.performance, 99);
  assert.equal(summary.overallRiskLevel, 'Critical Risk');
});
