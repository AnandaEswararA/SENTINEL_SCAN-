const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');

const { createApp } = require('../server');
const { createScansRepository } = require('../src/db/scans-repo');
const { runSecurityAudit } = require('../src/security');
const { createVirusTotalService } = require('../src/threat-intel/virustotal');

function makeFakeLhr(url, runtimeError = undefined) {
  return {
    lighthouseVersion: '12.8.2',
    requestedUrl: url,
    finalUrl: url,
    finalDisplayedUrl: url,
    fetchTime: new Date().toISOString(),
    gatherMode: 'navigation',
    runtimeError,
    configSettings: { formFactor: 'mobile', locale: 'en-US' },
    environment: { benchmarkIndex: 1500, networkUserAgent: 'TestAgent' },
    userAgent: 'HeadlessChrome/131.0.0.0',
    categories: {
      performance: { id: 'performance', title: 'Performance', score: 0.95, auditRefs: [] },
      accessibility: { id: 'accessibility', title: 'Accessibility', score: 1, auditRefs: [] },
      'best-practices': { id: 'best-practices', title: 'Best Practices', score: 0.92, auditRefs: [] },
      seo: { id: 'seo', title: 'SEO', score: 0.98, auditRefs: [] },
    },
    audits: {
      'first-contentful-paint': { id: 'first-contentful-paint', title: 'FCP', score: 0.98, displayValue: '0.8 s' },
    },
    i18n: { rendererFormattedStrings: {} },
  };
}

test('API integration: health, SSRF rejection, Lighthouse + prewarm fallback, cancellation, HTML/PDF reports, findings & compare', async () => {
  const targetServer = http.createServer((req, res) => {
    res.writeHead(200, {
      'Content-Type': 'text/html',
      'X-Content-Type-Options': 'nosniff',
      'Set-Cookie': 'sid=SECRET_DO_NOT_LEAK; Path=/; HttpOnly',
    });
    res.end('<html><head><title>Test Target</title></head><body>Hello</body></html>');
  });
  await new Promise((resolve) => targetServer.listen(0, '127.0.0.1', resolve));
  const targetPort = targetServer.address().port;
  const targetUrl = `http://127.0.0.1:${targetPort}/`;

  // Session repository (DB_HOST unset) tests full API flow including session history, findings, compare
  const origHost = process.env.DB_HOST;
  delete process.env.DB_HOST;

  let lighthouseCallCount = 0;
  let abortedObserved = false;

  const app = createApp({
    scansRepo: createScansRepository(),
    virusTotal: createVirusTotalService({
      getApiKey: () => 'vt-api-test-key',
      fetchFn: async (url, init) => {
        if (init.method === 'GET' && url.includes('/urls/')) {
          return { status: 404, ok: false, async json() { return {}; } };
        }
        if (init.method === 'GET' && url.includes('/domains/')) {
          return { status: 404, ok: false, async json() { return {}; } };
        }
        if (init.method === 'POST' && url.endsWith('/api/v3/urls')) {
          return { status: 200, ok: true, async json() { return { data: { id: 'vt-an-1' } }; } };
        }
        if (init.method === 'GET' && url.includes('/analyses/vt-an-1')) {
          return {
            status: 200,
            ok: true,
            async json() {
              return { data: { attributes: { status: 'completed', stats: { malicious: 0, suspicious: 0, harmless: 80, undetected: 10 } } } };
            },
          };
        }
        return { status: 404, ok: false, async json() { return {}; } };
      },
    }),
    validateTargetFn: async (rawUrl) => {
      const { validateTarget } = require('../src/security/url-validator');
      const isControlledLocal = String(rawUrl).includes(`127.0.0.1:${targetPort}`);
      return validateTarget(rawUrl, {
        allowPrivate: isControlledLocal,
        lookupFn: async (host) => {
          if (host === 'example.com') return [{ address: '93.184.216.34', family: 4 }];
          return require('dns').promises.lookup(host, { all: true });
        },
      });
    },
    runSecurityFn: async (rawUrl, opts) => {
      const isControlledLocal = String(rawUrl).includes(`127.0.0.1:${targetPort}`);
      return runSecurityAudit(rawUrl, { ...opts, allowPrivate: isControlledLocal, enableProbes: false });
    },
    runLighthouseFn: async ({ validatedTarget, usePrewarm, signal }) => {
      lighthouseCallCount += 1;
      if (validatedTarget.url.includes('slow-cancel')) {
        return new Promise((resolve, reject) => {
          signal.addEventListener('abort', () => {
            abortedObserved = true;
            reject(Object.assign(new Error('Aborted'), { name: 'AbortError' }));
          }, { once: true });
        });
      }
      if (!usePrewarm) {
        return makeFakeLhr(validatedTarget.url, { code: 'ERRORED_DOCUMENT_REQUEST' });
      }
      return makeFakeLhr(validatedTarget.url);
    },
  });

  const apiServer = http.createServer(app);
  await new Promise((resolve) => apiServer.listen(0, '127.0.0.1', resolve));
  const baseUrl = `http://127.0.0.1:${apiServer.address().port}`;

  try {
    // 1. Health & no wildcard CORS
    const healthRes = await fetch(`${baseUrl}/api/health`);
    assert.equal(healthRes.status, 200);
    assert.equal(healthRes.headers.get('access-control-allow-origin'), null);

    // 2. SSRF & protocol rejection
    for (const badUrl of [
      'http://169.254.169.254/latest/meta-data/',
      'http://127.0.0.1:8080/',
      'file:///etc/passwd',
    ]) {
      const badRes = await fetch(`${baseUrl}/api/analyze?url=${encodeURIComponent(badUrl)}`);
      assert.equal(badRes.status, 400);
    }

    // 3. First & Second analyze + prewarm fallback + cookie value redaction
    const a1Res = await fetch(`${baseUrl}/api/analyze?url=${encodeURIComponent(targetUrl)}&strategy=mobile`);
    assert.equal(a1Res.status, 200);
    const a1Json = await a1Res.json();
    assert.equal(lighthouseCallCount, 2);
    assert.equal(a1Json.prewarmed, true);
    assert.equal(JSON.stringify(a1Json).includes('SECRET_DO_NOT_LEAK'), false);
    assert.equal(JSON.stringify(a1Json).includes('vt-api-test-key'), false);
    assert.equal(a1Json.threatIntel.mode, 'local-files');
    assert.equal(a1Json.threatIntel.threatStatus, 'Suspicious'); // raw IP over HTTP
    assert.ok(a1Json.combinedRisk.separateScores.configurationSecurity !== null);

    // Local Threat Intel endpoints (lookup + feeds list)
    const vtLookupRes = await fetch(`${baseUrl}/api/threat-intel?url=${encodeURIComponent('https://example.com')}`);
    assert.equal(vtLookupRes.status, 200);
    const vtLookupJson = await vtLookupRes.json();
    assert.equal(vtLookupJson.threatIntel.threatStatus, 'No detections');
    assert.equal(vtLookupJson.threatIntel.isTrustedBaseline, true);

    const feedsRes = await fetch(`${baseUrl}/api/threat-intel/feeds`);
    assert.equal(feedsRes.status, 200);
    assert.ok((await feedsRes.json()).feeds.maliciousDomainsCount >= 1);
    const vtSubmitNoConsent = await fetch(`${baseUrl}/api/threat-intel/scan`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: 'https://example.com', confirmShare: false }),
    });
    assert.equal(vtSubmitNoConsent.status, 400);
    const vtSubmitOk = await fetch(`${baseUrl}/api/threat-intel/scan`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: 'https://example.com', confirmShare: true }),
    });
    assert.equal(vtSubmitOk.status, 200);
    const vtStatusRes = await fetch(`${baseUrl}/api/threat-intel/analysis/vt-an-1`);
    assert.equal(vtStatusRes.status, 200);
    assert.equal((await vtStatusRes.json()).analysis.analysisStatus, 'completed');

    const a2Res = await fetch(`${baseUrl}/api/analyze?url=${encodeURIComponent(targetUrl)}&strategy=desktop`);
    assert.equal(a2Res.status, 200);
    const a2Json = await a2Res.json();

    // 4. Lighthouse HTML export, Security HTML export, Security PDF export
    const lhHtmlRes = await fetch(`${baseUrl}/api/export-html`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ lhr: a1Json.lhr }),
    });
    assert.equal(lhHtmlRes.status, 200);
    assert.equal((await lhHtmlRes.text()).includes('__LIGHTHOUSE_JSON__'), true);

    const secHtmlRes = await fetch(`${baseUrl}/api/reports/security-html`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ security: a1Json.security, lhr: a1Json.lhr }),
    });
    assert.equal(secHtmlRes.status, 200);
    assert.equal((await secHtmlRes.text()).includes('SecurePage Security Assessment Report'), true);

    const secPdfRes = await fetch(`${baseUrl}/api/reports/security-pdf`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ security: a1Json.security, lhr: a1Json.lhr }),
    });
    assert.equal(secPdfRes.status, 200);
    assert.equal(secPdfRes.headers.get('content-type'), 'application/pdf');
    const pdfText = Buffer.from(await secPdfRes.arrayBuffer()).toString('utf8');
    assert.equal(pdfText.startsWith('%PDF-1.4'), true);

    // 5. Findings Explorer & Scan Comparison
    const findingsRes = await fetch(`${baseUrl}/api/findings?severity=Critical`);
    const findingsJson = await findingsRes.json();
    assert.ok(findingsJson.findings.length >= 1);

    const cmpRes = await fetch(
      `${baseUrl}/api/compare?baseId=${encodeURIComponent(a1Json.scanId)}&targetId=${encodeURIComponent(a2Json.scanId)}`
    );
    assert.equal(cmpRes.status, 200);
    const cmpJson = await cmpRes.json();
    assert.equal(cmpJson.comparison.scoreDelta, 0);

    // 6. Request cancellation via AbortController
    const controller = new AbortController();
    const cancelPromise = fetch(`${baseUrl}/api/analyze?url=${encodeURIComponent(`${targetUrl}slow-cancel`)}`, {
      signal: controller.signal,
    });
    setTimeout(() => controller.abort(), 80);
    await assert.rejects(() => cancelPromise, (err) => err.name === 'AbortError');
    await new Promise((r) => setTimeout(r, 80));
    assert.equal(abortedObserved, true);

    // 7. Offline File Malware Scanner API (/api/scan-file)
    const eicarRaw = `X5O!P%@AP[4\\PZX54(P^)7CC)7}${String.fromCharCode(36)}EICAR-STANDARD-ANTIVIRUS-TEST-FILE!${String.fromCharCode(36)}H+H*`;
    const fileMalRes = await fetch(`${baseUrl}/api/scan-file`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/octet-stream',
        'X-File-Name': encodeURIComponent('eicar.txt'),
      },
      body: Buffer.from(eicarRaw, 'utf8'),
    });
    assert.equal(fileMalRes.status, 200);
    const fileMalJson = await fileMalRes.json();
    assert.equal(fileMalJson.result.verdict, 'Malicious');
    assert.equal(fileMalJson.result.sha256, '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f');

    const fileCleanRes = await fetch(`${baseUrl}/api/scan-file`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        filename: 'hello.txt',
        contentBase64: Buffer.from('Clean document content', 'utf8').toString('base64'),
      }),
    });
    assert.equal(fileCleanRes.status, 200);
    assert.equal((await fileCleanRes.json()).result.verdict, 'Clean');

    const fileEmptyRes = await fetch(`${baseUrl}/api/scan-file`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ filename: 'empty.txt', contentBase64: '' }),
    });
    assert.equal(fileEmptyRes.status, 400);
  } finally {
    if (origHost !== undefined) process.env.DB_HOST = origHost;
    await new Promise((resolve) => apiServer.close(resolve));
    await new Promise((resolve) => targetServer.close(resolve));
  }
});
