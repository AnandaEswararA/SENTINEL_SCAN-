const test = require('node:test');
const assert = require('node:assert/strict');

const { analyzeSecurityHeaders } = require('../src/security/headers-analyzer');

test('analyzeSecurityHeaders detects missing headers and adds non-exploit disclaimer', () => {
  const res = analyzeSecurityHeaders({}, { isHttps: true });
  assert.equal(res.summary.total, 6);
  assert.equal(res.summary.good, 0);
  assert.equal(res.summary.missing, 6);
  assert.match(res.note, /do not by themselves prove/i);
});

test('analyzeSecurityHeaders marks strong headers as good and honors CSP frame-ancestors', () => {
  const res = analyzeSecurityHeaders(
    {
      'Content-Security-Policy': "default-src 'self'; frame-ancestors 'none'",
      'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'strict-origin-when-cross-origin',
      'Permissions-Policy': 'camera=(), microphone=()',
    },
    { isHttps: true }
  );

  assert.equal(res.summary.good, 6);
  assert.equal(res.findings.length, 0);
});

test('analyzeSecurityHeaders flags weak CSP unsafe-inline and short HSTS max-age', () => {
  const res = analyzeSecurityHeaders(
    {
      'Content-Security-Policy': "default-src 'self' 'unsafe-inline'",
      'Strict-Transport-Security': 'max-age=60',
      'X-Content-Type-Options': 'nosniff',
      'X-Frame-Options': 'DENY',
      'Referrer-Policy': 'unsafe-url',
      'Permissions-Policy': 'geolocation=()',
    },
    { isHttps: true }
  );

  assert.ok(res.findings.some((f) => f.id === 'hdr-weak-csp'));
  assert.ok(res.findings.some((f) => f.id === 'hdr-weak-hsts'));
  assert.ok(res.findings.some((f) => f.id === 'hdr-weak-referrer'));
});
