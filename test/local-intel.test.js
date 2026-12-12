const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');

const { createLocalThreatIntelService } = require('../src/threat-intel/local-intel');

test('Local Threat Intel identifies malicious feed domains, heuristic patterns, and clean trusted domains without APIs', () => {
  const svc = createLocalThreatIntelService();

  const clean = svc.analyze('https://example.com/');
  assert.equal(clean.mode, 'local-files');
  assert.equal(clean.threatStatus, 'No detections');
  assert.equal(clean.score, 100);
  assert.equal(clean.isTrustedBaseline, true);
  assert.equal(clean.reputation, 20);

  const mal = svc.analyze('https://malware.testing.google.test/bad');
  assert.equal(mal.threatStatus, 'Malicious');
  assert.ok(mal.stats.malicious >= 1);
  assert.ok(mal.score <= 60);
  assert.equal(mal.reputation, -50);

  const suspPath = svc.analyze('https://unknown-site.example/invoice.pdf.exe');
  assert.equal(suspPath.threatStatus, 'Malicious');
  assert.ok(suspPath.matchedRules.some((r) => r.classification === 'Double-Extension Executable Lure'));

  const suspHost = svc.analyze('https://xn--pple-43d.example/login');
  assert.equal(suspHost.threatStatus, 'Suspicious');
  assert.ok(suspHost.matchedRules.some((r) => r.classification.includes('Punycode')));
});

test('Local Threat Intel manages custom-blocklist.json indicators in an isolated directory', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'securepage-ti-'));
  try {
    // Copy baseline feeds into temp dir
    const srcDir = path.join(__dirname, '..', 'data', 'threat-intel');
    for (const file of ['malicious-domains.json', 'suspicious-patterns.json', 'trusted-domains.json', 'custom-blocklist.json']) {
      fs.copyFileSync(path.join(srcDir, file), path.join(tmpDir, file));
    }

    const svc = createLocalThreatIntelService({ dataDir: tmpDir });
    assert.equal(svc.analyze('https://custom-bad.example/').threatStatus, 'No detections');

    svc.addCustomIndicator({
      domain: 'custom-bad.example',
      severity: 'Malicious',
      classification: 'Custom Phishing Test',
    });

    const flagged = svc.analyze('https://sub.custom-bad.example/');
    assert.equal(flagged.threatStatus, 'Malicious');
    assert.ok(flagged.matchedRules.some((r) => r.engine === 'Custom Analyst Blocklist'));

    const removed = svc.removeCustomIndicator('custom-bad.example');
    assert.equal(removed, true);
    assert.equal(svc.analyze('https://custom-bad.example/').threatStatus, 'No detections');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
