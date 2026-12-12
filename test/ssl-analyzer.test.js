const test = require('node:test');
const assert = require('node:assert/strict');
const https = require('node:https');

const { analyzeSslTls } = require('../src/security/ssl-analyzer');
const { createTestCertificate } = require('./helpers/test-cert');

test('analyzeSslTls flags plain HTTP targets as HTTPS Disabled with Critical finding', async () => {
  const result = await analyzeSslTls({
    hostname: 'example.com',
    port: 80,
    protocol: 'http:',
    resolvedIp: '93.184.216.34',
  });

  assert.equal(result.httpsEnabled, false);
  assert.equal(result.certificateValid, false);
  assert.equal(result.status, 'HTTPS Disabled');
  assert.equal(result.findings[0].severity, 'Critical');
});

test('analyzeSslTls validates trusted certificate with matching hostname', async () => {
  const { cert, key } = createTestCertificate({
    commonName: 'localhost',
    dnsNames: ['localhost'],
    ips: ['127.0.0.1'],
  });

  const server = https.createServer({ key, cert }, (req, res) => {
    res.writeHead(200);
    res.end('ok');
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();

  try {
    const validRes = await analyzeSslTls(
      { hostname: 'localhost', port, protocol: 'https:', resolvedIp: '127.0.0.1' },
      { ca: cert }
    );
    assert.equal(validRes.httpsEnabled, true);
    assert.equal(validRes.certificateValid, true);
    assert.equal(validRes.hostnameMatched, true);
    assert.equal(validRes.status, 'Valid configuration');
    assert.equal(validRes.findings.length, 0);

    // Without trusting the test CA, it must detect the untrusted self-signed chain
    const untrustedRes = await analyzeSslTls({
      hostname: 'localhost',
      port,
      protocol: 'https:',
      resolvedIp: '127.0.0.1',
    });
    assert.equal(untrustedRes.certificateValid, false);
    assert.equal(untrustedRes.status, 'Untrusted certificate');
    assert.ok(untrustedRes.findings.some((f) => f.id === 'ssl-untrusted-cert'));
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test('analyzeSslTls detects expired certificate and hostname mismatch', async () => {
  const expired = createTestCertificate({
    commonName: 'wrong.example.com',
    dnsNames: ['wrong.example.com'],
    ips: [],
    notBefore: new Date(Date.now() - 10 * 86400000),
    notAfter: new Date(Date.now() - 86400000),
  });

  const server = https.createServer({ key: expired.key, cert: expired.cert }, (req, res) => {
    res.writeHead(200);
    res.end('expired');
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();

  try {
    const res = await analyzeSslTls(
      { hostname: 'localhost', port, protocol: 'https:', resolvedIp: '127.0.0.1' },
      { ca: expired.cert }
    );
    assert.equal(res.certificateValid, false);
    assert.equal(res.hostnameMatched, false);
    assert.equal(res.certificate.isExpired, true);
    assert.ok(res.findings.some((f) => f.id === 'ssl-cert-expired'));
    assert.ok(res.findings.some((f) => f.id === 'ssl-hostname-mismatch'));
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});
