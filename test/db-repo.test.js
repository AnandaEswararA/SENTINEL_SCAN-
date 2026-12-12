const test = require('node:test');
const assert = require('node:assert/strict');

const { createScansRepository } = require('../src/db/scans-repo');

function createNormalizedMockPool() {
  const websites = [];
  const scans = [];
  const findings = [];
  const ssls = [];
  const headers = [];
  const cookies = [];
  const perfs = [];
  let nextSiteId = 1;
  let nextScanId = 1;
  let nextFindingId = 1;

  return {
    async query(sql, params = []) {
      const up = sql.trim().toUpperCase();
      if (up.startsWith('CREATE TABLE')) return [[]];

      if (up.startsWith('INSERT IGNORE INTO WEBSITES')) {
        if (!websites.some((w) => w.origin === params[0])) {
          websites.push({ id: nextSiteId++, origin: params[0], hostname: params[1] });
        }
        return [{}];
      }
      if (up.startsWith('SELECT ID FROM WEBSITES')) {
        return [websites.filter((w) => w.origin === params[0])];
      }
      if (up.startsWith('INSERT INTO SCANS')) {
        const id = nextScanId++;
        scans.push({
          id,
          website_id: params[0],
          url: params[1],
          strategy: params[2],
          scanned_at: new Date('2026-12-07T15:00:00Z'),
          security_score: params[3],
          security_rating: params[4],
          performance_score: params[5],
          accessibility_score: params[6],
          seo_score: params[7],
          best_practices_score: params[8],
          prewarmed: params[9],
          technology_results: params[10],
          misconfig_results: params[11],
        });
        return [{ insertId: id }];
      }
      if (up.startsWith('INSERT INTO SSL_RESULTS')) {
        ssls.push({ scan_id: params[0], details_json: params[9] });
        return [{}];
      }
      if (up.startsWith('INSERT INTO HEADER_RESULTS')) {
        headers.push({ scan_id: params[0], checks_json: params[4] });
        return [{}];
      }
      if (up.startsWith('INSERT INTO COOKIE_RESULTS')) {
        cookies.push({ scan_id: params[0], cookies_json: params[3] });
        return [{}];
      }
      if (up.startsWith('INSERT INTO SECURITY_FINDINGS')) {
        findings.push({
          id: nextFindingId++,
          scan_id: params[0],
          finding_key: params[1],
          category: params[2],
          title: params[3],
          severity: params[4],
          status: params[5],
          score_impact: params[6],
          evidence: params[7],
          explanation: params[8],
          potential_impact: params[9],
          recommendation: params[10],
        });
        return [{}];
      }
      if (up.startsWith('INSERT INTO PERFORMANCE_RESULTS')) {
        perfs.push({ scan_id: params[0], lhr_report: params[7] });
        return [{}];
      }
      if (up.startsWith('SELECT S.ID, S.WEBSITE_ID')) {
        return [
          scans.slice().reverse().map((s) => ({
            ...s,
            issue_count: findings.filter((f) => f.scan_id === s.id).length,
          })),
        ];
      }
      if (up.startsWith('SELECT * FROM SCANS WHERE ID = ?')) {
        return [scans.filter((s) => s.id === params[0])];
      }
      if (up.startsWith('SELECT DETAILS_JSON FROM SSL_RESULTS')) {
        return [ssls.filter((r) => r.scan_id === params[0])];
      }
      if (up.startsWith('SELECT CHECKS_JSON FROM HEADER_RESULTS')) {
        return [headers.filter((r) => r.scan_id === params[0])];
      }
      if (up.startsWith('SELECT COOKIES_JSON FROM COOKIE_RESULTS')) {
        return [cookies.filter((r) => r.scan_id === params[0])];
      }
      if (up.startsWith('SELECT LHR_REPORT FROM PERFORMANCE_RESULTS')) {
        return [perfs.filter((r) => r.scan_id === params[0])];
      }
      if (up.startsWith('SELECT * FROM SECURITY_FINDINGS WHERE SCAN_ID = ?')) {
        return [findings.filter((r) => r.scan_id === params[0])];
      }
      if (up.startsWith('SELECT SF.*, S.URL')) {
        return [
          findings.map((f) => {
            const s = scans.find((sc) => sc.id === f.scan_id);
            return { ...f, url: s?.url, scanned_at: s?.scanned_at };
          }),
        ];
      }
      if (up.startsWith('DELETE FROM SCANS WHERE ID = ?')) {
        const idx = scans.findIndex((s) => s.id === params[0]);
        if (idx === -1) return [{ affectedRows: 0 }];
        scans.splice(idx, 1);
        return [{ affectedRows: 1 }];
      }
      return [[]];
    },
    async end() {},
  };
}

test('createScansRepository stores session memory fallback when MySQL is unconfigured', async () => {
  const origHost = process.env.DB_HOST;
  delete process.env.DB_HOST;
  try {
    const repo = createScansRepository();
    const saveRes = await repo.saveScan({
      url: 'https://example.com',
      security: { score: 80, rating: 'Needs improvement', findings: [{ id: 'f1', category: 'HTTP Headers', severity: 'Medium', title: 'Test' }] },
    });
    assert.equal(saveRes.saved, false);
    assert.equal(saveRes.storageMode, 'session');

    const list = await repo.listScans();
    assert.equal(list.dbConnected, false);
    assert.equal(list.scans.length, 1);
  } finally {
    if (origHost !== undefined) process.env.DB_HOST = origHost;
  }
});

test('createScansRepository saves, lists, filters findings, retrieves, and deletes normalized MySQL records', async () => {
  const pool = createNormalizedMockPool();
  const repo = createScansRepository({ pool });

  const saved = await repo.saveScan({
    url: 'https://example.com',
    strategy: 'mobile',
    lhr: {
      categories: {
        performance: { score: 0.94 },
        accessibility: { score: 1.0 },
        seo: { score: 0.91 },
        'best-practices': { score: 0.96 },
      },
      audits: {},
    },
    security: {
      score: 84,
      rating: 'Needs improvement',
      ssl: { httpsEnabled: true, certificateValid: true, status: 'Valid configuration' },
      headers: { summary: { good: 4, weak: 0, missing: 2 }, checks: [] },
      cookies: { totalCookies: 1, insecureCount: 0, cookies: [{ name: 'sid', secure: true, httpOnly: true, sameSite: 'Lax' }] },
      technologies: { webServer: [{ name: 'Nginx' }] },
      misconfigurations: { directoryListing: false },
      findings: [{ id: 'hdr-missing-csp', category: 'HTTP Headers', severity: 'Medium', title: 'Missing CSP', scoreImpact: -8 }],
    },
  });

  assert.equal(saved.saved, true);
  assert.equal(saved.id, 1);

  const list = await repo.listScans();
  assert.equal(list.dbConnected, true);
  assert.equal(list.scans.length, 1);
  assert.equal(list.scans[0].securityScore, 84);
  assert.equal(list.scans[0].issueCount, 1);

  const findingsRes = await repo.listFindings();
  assert.equal(findingsRes.findings.length, 1);
  assert.equal(findingsRes.findings[0].url, 'https://example.com');

  const fetched = await repo.getScanById(1);
  assert.equal(fetched.scan.url, 'https://example.com');
  assert.equal(fetched.scan.ssl.certificateValid, true);
  assert.equal(fetched.scan.findings.length, 1);

  const del = await repo.deleteScan(1);
  assert.equal(del.deleted, true);

  const afterDel = await repo.listScans();
  assert.equal(afterDel.scans.length, 0);
});
