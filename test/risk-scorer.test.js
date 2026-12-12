const test = require('node:test');
const assert = require('node:assert/strict');

const { calculateSecurityScore } = require('../src/security/risk-scorer');
const { detectTechnologies } = require('../src/security/tech-detector');

test('calculateSecurityScore deducts points by severity, clamps at 0..100, and includes disclaimer', () => {
  const clean = calculateSecurityScore([]);
  assert.equal(clean.score, 100);
  assert.equal(clean.rating, 'Good');
  assert.match(clean.disclaimer, /does not guarantee a website is secure/i);

  const mixed = calculateSecurityScore([
    { id: '1', severity: 'High', title: 'High issue' },
    { id: '2', severity: 'Medium', title: 'Medium issue' },
    { id: '3', severity: 'Low', title: 'Low issue' },
    { id: '4', severity: 'Informational', title: 'Info issue' },
  ]);
  // 100 - 15 - 8 - 4 - 0 = 73
  assert.equal(mixed.score, 73);
  assert.equal(mixed.rating, 'Needs improvement');
  assert.equal(mixed.totalDeduction, 27);
  assert.equal(mixed.findings[0].scoreImpact, -15);

  const severe = calculateSecurityScore([
    { id: 'a', severity: 'Critical', title: 'C1' },
    { id: 'b', severity: 'Critical', title: 'C2' },
    { id: 'c', severity: 'Critical', title: 'C3' },
    { id: 'd', severity: 'Critical', title: 'C4' },
  ]);
  assert.equal(severe.score, 0);
  assert.equal(severe.rating, 'Serious issue');
});

test('detectTechnologies identifies observable indicators with disclaimer', () => {
  const tech = detectTechnologies({
    headers: { server: 'nginx', 'x-powered-by': 'Express', 'cf-ray': '12345-IAD' },
    cookies: [{ name: 'PHPSESSID' }],
    htmlBody: '<html><head><meta name="generator" content="WordPress 6.5"></head><body></body></html>',
  });

  assert.ok(tech.webServer.some((t) => t.name === 'Nginx'));
  assert.ok(tech.frameworks.some((t) => t.name === 'Express'));
  assert.ok(tech.cdn.some((t) => t.name === 'Cloudflare'));
  assert.ok(tech.platforms.some((t) => t.name === 'WordPress'));
  assert.match(tech.disclaimer, /do not guarantee/i);
});
