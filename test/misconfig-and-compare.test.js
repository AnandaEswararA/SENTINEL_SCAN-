const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');

const { analyzeMisconfigurations } = require('../src/security/misconfig-detector');
const { detectTechnologies } = require('../src/security/tech-detector');
const { compareScans } = require('../src/security/scan-comparator');
const { calculateSecurityScore } = require('../src/security/risk-scorer');

test('detectTechnologies identifies exposed versions and outdated version indicators', () => {
  const tech = detectTechnologies({
    headers: {
      server: 'nginx/1.18.0',
      'x-powered-by': 'PHP/7.4.3',
    },
    htmlBody: '<script src="/assets/jquery-2.1.4.min.js"></script>',
  });

  assert.ok(tech.exposedVersions.some((v) => v.product === 'Nginx' && v.version === '1.18.0'));
  assert.ok(tech.exposedVersions.some((v) => v.product === 'PHP' && v.version === '7.4.3' && v.outdatedHint));
  assert.ok(tech.frameworks.some((f) => f.name === 'jQuery' && f.version === '2.1.4' && f.outdatedHint));
});

test('analyzeMisconfigurations detects directory listing, mixed content, version disclosure, and safe HEAD endpoints', async () => {
  const server = http.createServer((req, res) => {
    if (req.method === 'HEAD' && req.url === '/.git/HEAD') {
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end();
      return;
    }
    if (req.method === 'HEAD' && req.url === '/.well-known/security.txt') {
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end();
      return;
    }
    if (req.method === 'HEAD' && req.url === '/server-status') {
      res.writeHead(404);
      res.end();
      return;
    }
    res.writeHead(200);
    res.end('ok');
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();

  try {
    const html = `
      <html>
        <head><title>Index of /uploads</title></head>
        <body>
          <h1>Index of /uploads</h1>
          <a href="../">Parent Directory</a>
          <script src="http://insecure.example.com/app.js"></script>
        </body>
      </html>
    `;
    const tech = detectTechnologies({ headers: { server: 'Apache/2.4.49' } });
    const res = await analyzeMisconfigurations({
      validatedTarget: {
        url: `https://127.0.0.1:${port}/`,
        hostname: '127.0.0.1',
        port,
        protocol: 'https:',
        resolvedIp: '127.0.0.1',
      },
      headers: { server: 'Apache/2.4.49' },
      htmlBody: html,
      redirectChain: [{ url: 'https://example.com', statusCode: 302, location: 'http://example.com/login' }],
      technologies: tech,
      options: { allowPrivate: true, allowInsecureTls: true, enableProbes: true },
    });

    assert.equal(res.directoryListing, true);
    assert.equal(res.mixedContent.active.length, 1);
    assert.ok(res.findings.some((f) => f.id === 'misconfig-directory-listing'));
    assert.ok(res.findings.some((f) => f.id === 'misconfig-mixed-content-active'));
    assert.ok(res.findings.some((f) => f.id === 'misconfig-server-disclosure'));
    assert.ok(res.findings.some((f) => f.id === 'misconfig-downgrade-redirect'));
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test('compareScans computes new, resolved, unchanged findings, and score delta', () => {
  const baseScoring = calculateSecurityScore([
    { id: 'hdr-missing-csp', category: 'HTTP Headers', severity: 'Medium', title: 'Missing CSP' },
    { id: 'hdr-missing-hsts', category: 'HTTP Headers', severity: 'Medium', title: 'Missing HSTS' },
  ]);
  const targetScoring = calculateSecurityScore([
    { id: 'hdr-missing-csp', category: 'HTTP Headers', severity: 'Medium', title: 'Missing CSP' },
    { id: 'hdr-missing-xcto', category: 'HTTP Headers', severity: 'Low', title: 'Missing XCTO' },
  ]);

  const cmp = compareScans(
    {
      id: 1,
      url: 'https://example.com',
      securityScore: baseScoring.score,
      ssl: { certificateValid: false },
      headers: { summary: { good: 4 } },
      cookies: { insecureCount: 1 },
      findings: baseScoring.findings,
    },
    {
      id: 2,
      url: 'https://example.com',
      securityScore: targetScoring.score,
      ssl: { certificateValid: true },
      headers: { summary: { good: 5 } },
      cookies: { insecureCount: 0 },
      findings: targetScoring.findings,
    }
  );

  assert.equal(cmp.scoreDelta, 4); // 88 - 84
  assert.equal(cmp.summary.newCount, 1);
  assert.equal(cmp.summary.resolvedCount, 1);
  assert.equal(cmp.summary.unchangedCount, 1);
  assert.equal(cmp.newFindings[0].id, 'hdr-missing-xcto');
  assert.equal(cmp.resolvedFindings[0].id, 'hdr-missing-hsts');
  assert.ok(cmp.improvements.length >= 3);
});
