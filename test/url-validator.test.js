const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');

const {
  parseAndValidateUrl,
  validateTarget,
  safeFetchWithRedirects,
  isBlockedIp,
} = require('../src/security/url-validator');

test('parseAndValidateUrl allows valid HTTP/HTTPS and blocks non-HTTP protocols and credentials', () => {
  const valid = parseAndValidateUrl('example.com/path?a=1');
  assert.equal(valid.parsedUrl.href, 'https://example.com/path?a=1');
  assert.equal(valid.port, 443);

  assert.throws(() => parseAndValidateUrl('file:///etc/passwd'), /Unsupported protocol/);
  assert.throws(() => parseAndValidateUrl('ftp://example.com'), /Unsupported protocol/);
  assert.throws(() => parseAndValidateUrl('javascript:alert(1)'), /Unsupported protocol/);
  assert.throws(() => parseAndValidateUrl('data:text/html,<h1>x</h1>'), /Unsupported protocol/);
  assert.throws(() => parseAndValidateUrl('https://user:pass@example.com'), /embedded credentials/);
  assert.throws(() => parseAndValidateUrl(''), /required/);
});

test('isBlockedIp blocks loopback, private RFC1918, link-local, metadata, and IPv6 local/mapped ranges', () => {
  const blocked = [
    '127.0.0.1',
    '127.0.1.5',
    '10.0.0.1',
    '172.16.0.1',
    '172.31.255.255',
    '192.168.1.10',
    '169.254.169.254',
    '100.64.0.1',
    '0.0.0.0',
    '224.0.0.1',
    '::1',
    '::',
    'fe80::1',
    'fc00::1',
    'fd00:ec2::254',
    '::ffff:127.0.0.1',
    '::ffff:169.254.169.254',
  ];
  for (const ip of blocked) {
    assert.equal(isBlockedIp(ip), true, `Expected ${ip} to be blocked`);
  }

  const allowed = ['93.184.216.34', '8.8.8.8', '1.1.1.1', '172.32.0.1', '2606:2800:220:1:248:1893:25c8:1946'];
  for (const ip of allowed) {
    assert.equal(isBlockedIp(ip), false, `Expected ${ip} to be allowed`);
  }
});

test('validateTarget blocks SSRF hostnames, cloud metadata, and DNS resolution to private IPs', async () => {
  await assert.rejects(
    () => validateTarget('http://169.254.169.254/latest/meta-data/', { allowPrivate: true }),
    /cloud metadata/
  );
  await assert.rejects(
    () => validateTarget('http://metadata.google.internal/computeMetadata/v1/', { allowPrivate: true }),
    /cloud metadata/
  );
  await assert.rejects(
    () => validateTarget('http://localhost:3000', { allowPrivate: false }),
    /blocked/
  );
  // Simulate DNS rebinding / split-horizon resolving a public hostname to a private IP
  await assert.rejects(
    () =>
      validateTarget('https://rebind.attacker.example', {
        allowPrivate: false,
        lookupFn: async () => [{ address: '10.0.0.5', family: 4 }],
      }),
    /blocked private/
  );

  const ok = await validateTarget('https://example.com', {
    allowPrivate: false,
    lookupFn: async () => [{ address: '93.184.216.34', family: 4 }],
  });
  assert.equal(ok.resolvedIp, '93.184.216.34');
  assert.equal(ok.isPrivateTarget, false);
});

test('safeFetchWithRedirects revalidates redirects and blocks redirect to private/metadata target', async () => {
  const server = http.createServer((req, res) => {
    if (req.url === '/ok-redirect') {
      res.writeHead(302, { Location: '/final' });
      res.end();
      return;
    }
    if (req.url === '/ssrf-redirect') {
      res.writeHead(302, { Location: 'http://169.254.169.254/latest/meta-data/' });
      res.end();
      return;
    }
    res.writeHead(200, { 'Content-Type': 'text/html' });
    res.end('<html><body>Hello</body></html>');
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();

  try {
    const okRes = await safeFetchWithRedirects(`http://127.0.0.1:${port}/ok-redirect`, {
      allowPrivate: true,
    });
    assert.equal(okRes.statusCode, 200);
    assert.equal(okRes.redirectChain.length, 1);

    await assert.rejects(
      () => safeFetchWithRedirects(`http://127.0.0.1:${port}/ssrf-redirect`, { allowPrivate: true }),
      /cloud metadata/
    );
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});
