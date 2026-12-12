const test = require('node:test');
const assert = require('node:assert/strict');

const { analyzeCookies } = require('../src/security/cookies-analyzer');

test('analyzeCookies checks Secure, HttpOnly, SameSite, expiration and NEVER exposes cookie values', () => {
  const secretToken = 'SUPER_SECRET_SESSION_TOKEN_XYZ_987654';
  const res = analyzeCookies(
    [
      `session_id=${secretToken}; Path=/; HttpOnly`,
      `prefs=dark_mode; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=3600`,
      `cross=abc; SameSite=None`,
    ],
    { isHttps: true }
  );

  assert.equal(res.totalCookies, 3);
  assert.equal(res.insecureCount, 2);

  // Verify secret cookie value is completely absent from serialized output
  const serialized = JSON.stringify(res);
  assert.equal(serialized.includes(secretToken), false);
  assert.equal(serialized.includes('dark_mode'), false);
  assert.equal(serialized.includes('=abc'), false);

  const sessionCk = res.cookies.find((c) => c.name === 'session_id');
  assert.equal(sessionCk.isSessionCookie, true);
  assert.equal(sessionCk.secure, false);
  assert.equal(sessionCk.httpOnly, true);
  assert.equal(sessionCk.sameSite, 'Missing');

  const prefsCk = res.cookies.find((c) => c.name === 'prefs');
  assert.equal(prefsCk.isSessionCookie, false);
  assert.equal(prefsCk.issues.length, 0);

  assert.ok(res.findings.some((f) => f.id === 'cookie-samesite-none-insecure-cross'));
});
