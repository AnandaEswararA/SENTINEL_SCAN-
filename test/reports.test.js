const test = require('node:test');
const assert = require('node:assert/strict');

const { generateSecurityHtmlReport } = require('../src/reports/security-report-generator');
const { generateSecurityPdfBuffer } = require('../src/reports/pdf-generator');

const sampleSecurity = {
  analyzedAt: '2026-12-07T15:00:00Z',
  requestedUrl: 'https://example.com/',
  finalUrl: 'https://example.com/',
  httpStatus: 200,
  score: 84,
  rating: 'Needs improvement',
  severityCounts: { Critical: 0, High: 0, Medium: 2, Low: 0, Informational: 0 },
  disclaimer: 'Configuration hygiene only.',
  ssl: {
    httpsEnabled: true,
    certificateValid: true,
    hostnameMatched: true,
    status: 'Valid configuration',
    protocolVersion: 'TLSv1.3',
    httpRedirectsToHttps: true,
    certificate: { issuer: 'Test CA', validTo: '2027-01-01' },
  },
  headers: {
    checks: [
      { name: 'Content-Security-Policy', status: 'missing', severity: 'Medium', value: null, recommendation: 'Add CSP' },
    ],
  },
  cookies: {
    cookies: [
      { name: 'sid', expiration: 'Session', secure: true, httpOnly: true, sameSite: 'Lax', issues: [] },
    ],
  },
  technologies: {
    webServer: [{ name: 'Nginx', version: '1.25.0' }],
    frameworks: [],
    languages: [],
    cdn: [],
    platforms: [],
    disclaimer: 'Observable indicators only.',
  },
  findings: [
    {
      id: 'hdr-missing-csp',
      category: 'HTTP Headers',
      title: 'Missing Content-Security-Policy (CSP) header',
      severity: 'Medium',
      scoreImpact: -8,
      description: 'No CSP returned.',
      evidence: 'Header absent',
      potentialImpact: 'Reduced XSS defense-in-depth.',
      recommendation: 'Configure strict CSP.',
      secureExample: "Content-Security-Policy: default-src 'self';",
    },
  ],
};

const sampleLhr = {
  lighthouseVersion: '12.8.2',
  categories: {
    performance: { score: 0.99 },
    accessibility: { score: 1 },
    'best-practices': { score: 0.96 },
    seo: { score: 0.92 },
  },
  audits: {
    'largest-contentful-paint': { displayValue: '0.9 s' },
    'cumulative-layout-shift': { displayValue: '0' },
  },
};

test('generateSecurityHtmlReport renders executive security + supporting performance HTML', () => {
  const html = generateSecurityHtmlReport({ security: sampleSecurity, lhr: sampleLhr });
  assert.ok(html.includes('SecurePage Security Assessment Report'));
  assert.ok(html.includes('https://example.com/'));
  assert.ok(html.includes('84 / 100'));
  assert.ok(html.includes('Supporting Performance Summary'));
  assert.ok(html.includes('Missing Content-Security-Policy'));
});

test('generateSecurityPdfBuffer generates a valid multi-object PDF 1.4 buffer', () => {
  const buf = generateSecurityPdfBuffer({ security: sampleSecurity, lhr: sampleLhr });
  assert.equal(Buffer.isBuffer(buf), true);
  const str = buf.toString('utf8');
  assert.equal(str.startsWith('%PDF-1.4'), true);
  assert.equal(str.trimEnd().endsWith('%%EOF'), true);
  assert.ok(str.includes('SECUREPAGE - WEBSITE SECURITY ASSESSMENT REPORT'));
  assert.ok(str.includes('https://example.com/'));
  assert.ok(str.includes('xref'));
});
