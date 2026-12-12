const mysql = require('mysql2/promise');

const SCHEMA_STATEMENTS = [
  `CREATE TABLE IF NOT EXISTS users (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    username VARCHAR(100) NOT NULL,
    email VARCHAR(255) NOT NULL,
    role VARCHAR(32) NOT NULL DEFAULT 'analyst',
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    UNIQUE KEY uk_users_email (email)
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
  `CREATE TABLE IF NOT EXISTS websites (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    origin VARCHAR(512) NOT NULL,
    hostname VARCHAR(255) NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    UNIQUE KEY uk_websites_origin (origin(191)),
    INDEX idx_websites_hostname (hostname)
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
  `CREATE TABLE IF NOT EXISTS scans (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    website_id BIGINT UNSIGNED NOT NULL,
    user_id BIGINT UNSIGNED NULL,
    url VARCHAR(2048) NOT NULL,
    strategy VARCHAR(16) NOT NULL DEFAULT 'mobile',
    scanned_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    security_score TINYINT UNSIGNED NULL,
    security_rating VARCHAR(40) NULL,
    performance_score TINYINT UNSIGNED NULL,
    accessibility_score TINYINT UNSIGNED NULL,
    seo_score TINYINT UNSIGNED NULL,
    best_practices_score TINYINT UNSIGNED NULL,
    prewarmed TINYINT(1) NOT NULL DEFAULT 0,
    technology_results JSON NULL,
    misconfig_results JSON NULL,
    PRIMARY KEY (id),
    INDEX idx_scans_scanned_at (scanned_at DESC),
    INDEX idx_scans_website_time (website_id, scanned_at DESC),
    CONSTRAINT fk_scans_website FOREIGN KEY (website_id) REFERENCES websites(id) ON DELETE CASCADE,
    CONSTRAINT fk_scans_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
  `CREATE TABLE IF NOT EXISTS security_findings (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    scan_id BIGINT UNSIGNED NOT NULL,
    finding_key VARCHAR(191) NOT NULL,
    category VARCHAR(64) NOT NULL,
    title VARCHAR(255) NOT NULL,
    severity VARCHAR(24) NOT NULL,
    status VARCHAR(24) NOT NULL DEFAULT 'Open',
    score_impact SMALLINT NOT NULL DEFAULT 0,
    evidence TEXT NULL,
    explanation TEXT NULL,
    potential_impact TEXT NULL,
    recommendation TEXT NULL,
    PRIMARY KEY (id),
    INDEX idx_findings_scan (scan_id),
    INDEX idx_findings_severity (severity),
    INDEX idx_findings_category (category),
    CONSTRAINT fk_findings_scan FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
  `CREATE TABLE IF NOT EXISTS ssl_results (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    scan_id BIGINT UNSIGNED NOT NULL,
    https_enabled TINYINT(1) NOT NULL DEFAULT 0,
    certificate_valid TINYINT(1) NOT NULL DEFAULT 0,
    hostname_matched TINYINT(1) NOT NULL DEFAULT 0,
    status VARCHAR(64) NOT NULL,
    protocol_version VARCHAR(32) NULL,
    issuer VARCHAR(255) NULL,
    valid_to VARCHAR(64) NULL,
    http_redirects_to_https TINYINT(1) NULL,
    details_json JSON NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uk_ssl_scan (scan_id),
    CONSTRAINT fk_ssl_scan FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
  `CREATE TABLE IF NOT EXISTS header_results (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    scan_id BIGINT UNSIGNED NOT NULL,
    good_count SMALLINT UNSIGNED NOT NULL DEFAULT 0,
    weak_count SMALLINT UNSIGNED NOT NULL DEFAULT 0,
    missing_count SMALLINT UNSIGNED NOT NULL DEFAULT 0,
    checks_json JSON NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uk_headers_scan (scan_id),
    CONSTRAINT fk_headers_scan FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
  `CREATE TABLE IF NOT EXISTS cookie_results (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    scan_id BIGINT UNSIGNED NOT NULL,
    total_cookies SMALLINT UNSIGNED NOT NULL DEFAULT 0,
    insecure_count SMALLINT UNSIGNED NOT NULL DEFAULT 0,
    cookies_json JSON NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uk_cookies_scan (scan_id),
    CONSTRAINT fk_cookies_scan FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
  `CREATE TABLE IF NOT EXISTS performance_results (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    scan_id BIGINT UNSIGNED NOT NULL,
    fcp VARCHAR(32) NULL,
    lcp VARCHAR(32) NULL,
    tbt VARCHAR(32) NULL,
    cls VARCHAR(32) NULL,
    speed_index VARCHAR(32) NULL,
    tti VARCHAR(32) NULL,
    lhr_report MEDIUMTEXT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uk_perf_scan (scan_id),
    CONSTRAINT fk_perf_scan FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
  `CREATE TABLE IF NOT EXISTS scan_comparisons (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    website_id BIGINT UNSIGNED NOT NULL,
    base_scan_id BIGINT UNSIGNED NOT NULL,
    target_scan_id BIGINT UNSIGNED NOT NULL,
    score_delta SMALLINT NOT NULL DEFAULT 0,
    new_count SMALLINT UNSIGNED NOT NULL DEFAULT 0,
    resolved_count SMALLINT UNSIGNED NOT NULL DEFAULT 0,
    unchanged_count SMALLINT UNSIGNED NOT NULL DEFAULT 0,
    comparison_json JSON NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    INDEX idx_comp_website (website_id, created_at DESC),
    CONSTRAINT fk_comp_website FOREIGN KEY (website_id) REFERENCES websites(id) ON DELETE CASCADE,
    CONSTRAINT fk_comp_base FOREIGN KEY (base_scan_id) REFERENCES scans(id) ON DELETE CASCADE,
    CONSTRAINT fk_comp_target FOREIGN KEY (target_scan_id) REFERENCES scans(id) ON DELETE CASCADE
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
];

function parseJsonField(val) {
  if (val === null || val === undefined) return null;
  if (typeof val === 'string') {
    try { return JSON.parse(val); } catch (_) { return null; }
  }
  return val;
}

function toScoreInt(score01) {
  if (typeof score01 !== 'number' || Number.isNaN(score01)) return null;
  return Math.max(0, Math.min(100, Math.round(score01 * 100)));
}

function createScansRepository({ pool = null, config = null } = {}) {
  let activePool = pool;
  let initialized = false;
  let lastError = null;

  // Non-persistent session buffer used only when MySQL is unconfigured/offline
  // so comparison & findings explorer still work in live demos without faking DB status.
  const sessionScans = [];
  let nextSessionId = 1;

  function getDbConfig() {
    if (config) return config;
    const host = process.env.DB_HOST;
    if (!host) return null;
    return {
      host,
      port: Number(process.env.DB_PORT || 3306),
      user: process.env.DB_USER || 'root',
      password: process.env.DB_PASSWORD || '',
      database: process.env.DB_NAME || 'securepage',
      waitForConnections: true,
      connectionLimit: 10,
      connectTimeout: 5000,
    };
  }

  async function ensureReady() {
    if (initialized && activePool) return true;
    if (!activePool) {
      const dbConf = getDbConfig();
      if (!dbConf) {
        lastError = 'MySQL is not configured (set DB_HOST in environment)';
        return false;
      }
      activePool = mysql.createPool(dbConf);
    }

    try {
      for (const stmt of SCHEMA_STATEMENTS) {
        await activePool.query(stmt);
      }
      initialized = true;
      lastError = null;
      return true;
    } catch (err) {
      lastError = err.message;
      initialized = false;
      return false;
    }
  }

  function extractOriginAndHost(urlStr) {
    try {
      const u = new URL(urlStr);
      return { origin: u.origin, hostname: u.hostname };
    } catch (_) {
      return { origin: String(urlStr).slice(0, 512), hostname: 'unknown' };
    }
  }

  async function saveScan({ url, strategy = 'mobile', prewarmed = false, lhr = null, security = null }) {
    const cats = lhr?.categories || {};
    const audits = lhr?.audits || {};
    const perfScore = toScoreInt(cats.performance?.score);
    const a11yScore = toScoreInt(cats.accessibility?.score);
    const seoScore = toScoreInt(cats.seo?.score);
    const bpScore = toScoreInt(cats['best-practices']?.score);
    const secScore = typeof security?.score === 'number' ? security.score : null;
    const secRating = security?.rating || null;

    const ready = await ensureReady();
    if (!ready) {
      // Save to session memory buffer (explicitly marked storageMode: 'session')
      const sessionId = `S-${nextSessionId++}`;
      const record = {
        id: sessionId,
        storageMode: 'session',
        url: String(url),
        strategy: strategy === 'desktop' ? 'desktop' : 'mobile',
        scannedAt: new Date().toISOString(),
        securityScore: secScore,
        securityRating: secRating,
        performanceScore: perfScore,
        accessibilityScore: a11yScore,
        seoScore,
        bestPracticesScore: bpScore,
        prewarmed: Boolean(prewarmed),
        ssl: security?.ssl || null,
        headers: security?.headers || null,
        cookies: security?.cookies || null,
        technologies: security?.technologies || null,
        misconfigurations: security?.misconfigurations || null,
        findings: security?.findings || [],
        lhr,
      };
      sessionScans.unshift(record);
      if (sessionScans.length > 40) sessionScans.pop();
      return { saved: false, sessionId, storageMode: 'session', reason: lastError };
    }

    const { origin, hostname } = extractOriginAndHost(url);
    await activePool.query(
      'INSERT IGNORE INTO websites (origin, hostname) VALUES (?, ?)',
      [origin.slice(0, 512), hostname.slice(0, 255)]
    );
    const [siteRows] = await activePool.query('SELECT id FROM websites WHERE origin = ? LIMIT 1', [origin.slice(0, 512)]);
    const websiteId = siteRows[0]?.id;

    const [scanRes] = await activePool.query(
      `INSERT INTO scans (
        website_id, url, strategy, security_score, security_rating,
        performance_score, accessibility_score, seo_score, best_practices_score,
        prewarmed, technology_results, misconfig_results
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        websiteId,
        String(url).slice(0, 2048),
        strategy === 'desktop' ? 'desktop' : 'mobile',
        secScore,
        secRating,
        perfScore,
        a11yScore,
        seoScore,
        bpScore,
        prewarmed ? 1 : 0,
        security?.technologies ? JSON.stringify(security.technologies) : null,
        security?.misconfigurations ? JSON.stringify(security.misconfigurations) : null,
      ]
    );
    const scanId = scanRes.insertId;

    if (security?.ssl) {
      const ssl = security.ssl;
      await activePool.query(
        `INSERT INTO ssl_results (
          scan_id, https_enabled, certificate_valid, hostname_matched, status,
          protocol_version, issuer, valid_to, http_redirects_to_https, details_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [
          scanId,
          ssl.httpsEnabled ? 1 : 0,
          ssl.certificateValid ? 1 : 0,
          ssl.hostnameMatched ? 1 : 0,
          String(ssl.status || 'Unknown').slice(0, 64),
          ssl.protocolVersion || null,
          ssl.certificate?.issuer ? String(ssl.certificate.issuer).slice(0, 255) : null,
          ssl.certificate?.validTo || null,
          ssl.httpRedirectsToHttps === null || ssl.httpRedirectsToHttps === undefined ? null : (ssl.httpRedirectsToHttps ? 1 : 0),
          JSON.stringify(ssl),
        ]
      );
    }

    if (security?.headers) {
      const sum = security.headers.summary || {};
      await activePool.query(
        `INSERT INTO header_results (scan_id, good_count, weak_count, missing_count, checks_json)
         VALUES (?, ?, ?, ?, ?)`,
        [scanId, sum.good || 0, sum.weak || 0, sum.missing || 0, JSON.stringify(security.headers)]
      );
    }

    if (security?.cookies) {
      await activePool.query(
        `INSERT INTO cookie_results (scan_id, total_cookies, insecure_count, cookies_json)
         VALUES (?, ?, ?, ?)`,
        [
          scanId,
          security.cookies.totalCookies || 0,
          security.cookies.insecureCount || 0,
          JSON.stringify(security.cookies),
        ]
      );
    }

    if (Array.isArray(security?.findings)) {
      for (const f of security.findings) {
        await activePool.query(
          `INSERT INTO security_findings (
            scan_id, finding_key, category, title, severity, status, score_impact,
            evidence, explanation, potential_impact, recommendation
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          [
            scanId,
            String(f.findingKey || f.id || 'finding').slice(0, 191),
            String(f.category || 'Security').slice(0, 64),
            String(f.title || 'Security finding').slice(0, 255),
            String(f.severity || 'Informational').slice(0, 24),
            String(f.status || 'Open').slice(0, 24),
            Number(f.scoreImpact || 0),
            f.evidence || f.technicalDetails || null,
            f.description || null,
            f.potentialImpact || f.whyItMatters || null,
            f.recommendation || null,
          ]
        );
      }
    }

    if (lhr) {
      await activePool.query(
        `INSERT INTO performance_results (scan_id, fcp, lcp, tbt, cls, speed_index, tti, lhr_report)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
        [
          scanId,
          audits['first-contentful-paint']?.displayValue || null,
          audits['largest-contentful-paint']?.displayValue || null,
          audits['total-blocking-time']?.displayValue || null,
          audits['cumulative-layout-shift']?.displayValue || null,
          audits['speed-index']?.displayValue || null,
          audits['interactive']?.displayValue || null,
          JSON.stringify(lhr),
        ]
      );
    }

    return { saved: true, id: scanId, websiteId, storageMode: 'mysql' };
  }

  async function listScans({ limit = 30, offset = 0, website = '' } = {}) {
    const ready = await ensureReady();
    if (!ready) {
      const filtered = website
        ? sessionScans.filter((s) => s.url.toLowerCase().includes(website.toLowerCase()))
        : sessionScans;
      return {
        dbConnected: false,
        storageMode: 'session',
        error: lastError,
        scans: filtered.map((s) => ({
          id: s.id,
          url: s.url,
          strategy: s.strategy,
          scannedAt: s.scannedAt,
          securityScore: s.securityScore,
          securityRating: s.securityRating,
          performanceScore: s.performanceScore,
          accessibilityScore: s.accessibilityScore,
          seoScore: s.seoScore,
          bestPracticesScore: s.bestPracticesScore,
          issueCount: s.findings.length,
        })),
      };
    }

    const safeLimit = Math.max(1, Math.min(100, Number(limit) || 30));
    const safeOffset = Math.max(0, Number(offset) || 0);
    const params = [];
    let whereClause = '';
    if (website) {
      whereClause = 'WHERE s.url LIKE ?';
      params.push(`%${website}%`);
    }
    params.push(safeLimit, safeOffset);

    const [rows] = await activePool.query(
      `SELECT s.id, s.website_id, s.url, s.strategy, s.scanned_at,
              s.security_score, s.security_rating, s.performance_score,
              s.accessibility_score, s.seo_score, s.best_practices_score,
              (SELECT COUNT(*) FROM security_findings sf WHERE sf.scan_id = s.id) AS issue_count
       FROM scans s
       ${whereClause}
       ORDER BY s.scanned_at DESC, s.id DESC
       LIMIT ? OFFSET ?`,
      params
    );

    return {
      dbConnected: true,
      storageMode: 'mysql',
      scans: rows.map((row) => ({
        id: row.id,
        websiteId: row.website_id,
        url: row.url,
        strategy: row.strategy,
        scannedAt: row.scanned_at,
        securityScore: row.security_score,
        securityRating: row.security_rating,
        performanceScore: row.performance_score,
        accessibilityScore: row.accessibility_score,
        seoScore: row.seo_score,
        bestPracticesScore: row.best_practices_score,
        issueCount: Number(row.issue_count || 0),
      })),
    };
  }

  async function getScanById(id) {
    const ready = await ensureReady();
    if (!ready) {
      const found = sessionScans.find((s) => String(s.id) === String(id)) || null;
      return { dbConnected: false, storageMode: 'session', error: lastError, scan: found };
    }

    const numericId = Number(id);
    if (!Number.isInteger(numericId) || numericId <= 0) {
      return { dbConnected: true, storageMode: 'mysql', scan: null };
    }

    const [rows] = await activePool.query('SELECT * FROM scans WHERE id = ? LIMIT 1', [numericId]);
    if (!rows || rows.length === 0) {
      return { dbConnected: true, storageMode: 'mysql', scan: null };
    }

    const row = rows[0];
    const [sslRows] = await activePool.query('SELECT details_json FROM ssl_results WHERE scan_id = ? LIMIT 1', [numericId]);
    const [hdrRows] = await activePool.query('SELECT checks_json FROM header_results WHERE scan_id = ? LIMIT 1', [numericId]);
    const [ckRows] = await activePool.query('SELECT cookies_json FROM cookie_results WHERE scan_id = ? LIMIT 1', [numericId]);
    const [perfRows] = await activePool.query('SELECT lhr_report FROM performance_results WHERE scan_id = ? LIMIT 1', [numericId]);
    const [findingRows] = await activePool.query('SELECT * FROM security_findings WHERE scan_id = ? ORDER BY id ASC', [numericId]);

    const { enrichFinding } = require('../security/remediation');

    return {
      dbConnected: true,
      storageMode: 'mysql',
      scan: {
        id: row.id,
        websiteId: row.website_id,
        url: row.url,
        strategy: row.strategy,
        scannedAt: row.scanned_at,
        securityScore: row.security_score,
        securityRating: row.security_rating,
        performanceScore: row.performance_score,
        accessibilityScore: row.accessibility_score,
        seoScore: row.seo_score,
        bestPracticesScore: row.best_practices_score,
        prewarmed: Boolean(row.prewarmed),
        ssl: parseJsonField(sslRows[0]?.details_json),
        headers: parseJsonField(hdrRows[0]?.checks_json),
        cookies: parseJsonField(ckRows[0]?.cookies_json),
        technologies: parseJsonField(row.technology_results),
        misconfigurations: parseJsonField(row.misconfig_results),
        findings: findingRows.map((f) =>
          enrichFinding({
            id: f.finding_key,
            findingKey: f.finding_key,
            category: f.category,
            title: f.title,
            severity: f.severity,
            status: f.status,
            scoreImpact: f.score_impact,
            evidence: f.evidence,
            description: f.explanation,
            potentialImpact: f.potential_impact,
            recommendation: f.recommendation,
          })
        ),
        lhr: parseJsonField(perfRows[0]?.lhr_report),
      },
    };
  }

  async function listFindings({ severity = '', category = '', website = '', status = '', date = '' } = {}) {
    const ready = await ensureReady();
    if (!ready) {
      const items = [];
      for (const s of sessionScans) {
        if (website && !s.url.toLowerCase().includes(website.toLowerCase())) continue;
        if (date && !String(s.scannedAt).startsWith(date)) continue;
        for (const f of s.findings) {
          if (severity && f.severity.toLowerCase() !== severity.toLowerCase()) continue;
          if (category && f.category.toLowerCase() !== category.toLowerCase()) continue;
          if (status && (f.status || 'Open').toLowerCase() !== status.toLowerCase()) continue;
          items.push({ ...f, scanId: s.id, url: s.url, scannedAt: s.scannedAt });
        }
      }
      return { dbConnected: false, storageMode: 'session', findings: items };
    }

    const conds = [];
    const params = [];
    if (severity) { conds.push('sf.severity = ?'); params.push(severity); }
    if (category) { conds.push('sf.category = ?'); params.push(category); }
    if (status) { conds.push('sf.status = ?'); params.push(status); }
    if (website) { conds.push('s.url LIKE ?'); params.push(`%${website}%`); }
    if (date) { conds.push('DATE(s.scanned_at) = ?'); params.push(date); }

    const where = conds.length ? `WHERE ${conds.join(' AND ')}` : '';
    const [rows] = await activePool.query(
      `SELECT sf.*, s.url, s.scanned_at
       FROM security_findings sf
       INNER JOIN scans s ON s.id = sf.scan_id
       ${where}
       ORDER BY s.scanned_at DESC, sf.id ASC
       LIMIT 200`,
      params
    );

    const { enrichFinding } = require('../security/remediation');
    return {
      dbConnected: true,
      storageMode: 'mysql',
      findings: rows.map((r) => ({
        ...enrichFinding({
          id: r.finding_key,
          findingKey: r.finding_key,
          category: r.category,
          title: r.title,
          severity: r.severity,
          status: r.status,
          scoreImpact: r.score_impact,
          evidence: r.evidence,
          description: r.explanation,
          potentialImpact: r.potential_impact,
          recommendation: r.recommendation,
        }),
        scanId: r.scan_id,
        url: r.url,
        scannedAt: r.scanned_at,
      })),
    };
  }

  async function saveComparison(comparison) {
    const ready = await ensureReady();
    if (!ready) return { saved: false };
    const baseId = Number(comparison.baseScan?.id);
    const targetId = Number(comparison.targetScan?.id);
    if (!Number.isInteger(baseId) || !Number.isInteger(targetId)) return { saved: false };

    const [scanRows] = await activePool.query('SELECT website_id FROM scans WHERE id = ? LIMIT 1', [targetId]);
    const websiteId = scanRows[0]?.website_id;
    if (!websiteId) return { saved: false };

    const [res] = await activePool.query(
      `INSERT INTO scan_comparisons (
        website_id, base_scan_id, target_scan_id, score_delta,
        new_count, resolved_count, unchanged_count, comparison_json
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        websiteId,
        baseId,
        targetId,
        comparison.scoreDelta,
        comparison.summary.newCount,
        comparison.summary.resolvedCount,
        comparison.summary.unchangedCount,
        JSON.stringify(comparison),
      ]
    );
    return { saved: true, id: res.insertId };
  }

  async function deleteScan(id) {
    const ready = await ensureReady();
    if (!ready) {
      const idx = sessionScans.findIndex((s) => String(s.id) === String(id));
      if (idx === -1) return { dbConnected: false, storageMode: 'session', deleted: false };
      sessionScans.splice(idx, 1);
      return { dbConnected: false, storageMode: 'session', deleted: true };
    }

    const numericId = Number(id);
    if (!Number.isInteger(numericId) || numericId <= 0) {
      return { dbConnected: true, storageMode: 'mysql', deleted: false };
    }

    const [result] = await activePool.query('DELETE FROM scans WHERE id = ?', [numericId]);
    return { dbConnected: true, storageMode: 'mysql', deleted: (result?.affectedRows || 0) > 0 };
  }

  async function getStatus() {
    const ready = await ensureReady();
    return { connected: ready, error: lastError };
  }

  async function close() {
    if (activePool && typeof activePool.end === 'function') {
      await activePool.end();
    }
    initialized = false;
  }

  return {
    ensureReady,
    saveScan,
    listScans,
    getScanById,
    listFindings,
    saveComparison,
    deleteScan,
    getStatus,
    close,
  };
}

module.exports = { createScansRepository, SCHEMA_STATEMENTS };
