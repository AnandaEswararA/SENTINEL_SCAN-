require('dotenv').config();

const express = require('express');
const lighthouseModule = require('lighthouse');
const lighthouse = lighthouseModule.default || lighthouseModule;
const desktopConfig = require('lighthouse/core/config/desktop-config.js').default;
const { ReportGenerator } = require('lighthouse/report/generator/report-generator.js');
const chromeLauncher = require('chrome-launcher');
const CDP = require('chrome-remote-interface');
const path = require('path');

const { validateTarget } = require('./src/security/url-validator');
const { runSecurityAudit } = require('./src/security');
const { compareScans } = require('./src/security/scan-comparator');
const { buildCombinedRiskSummary } = require('./src/security/combined-risk');
const { createVirusTotalService } = require('./src/threat-intel/virustotal');
const { createThreatIntelCoordinator } = require('./src/threat-intel');
const { createFileMalwareScanner } = require('./src/threat-intel/file-scanner');
const { createScansRepository } = require('./src/db/scans-repo');
const { createRateLimiter } = require('./src/utils/rate-limiter');
const { generateSecurityHtmlReport } = require('./src/reports/security-report-generator');
const { generateSecurityPdfBuffer } = require('./src/reports/pdf-generator');

const MAX_CONCURRENT = Number(process.env.MAX_CONCURRENT_SCANS || 3);
const LIGHTHOUSE_TIMEOUT_MS = Number(process.env.LIGHTHOUSE_TIMEOUT_MS || 90000);
const TOTAL_ANALYZE_BUDGET_MS = Number(process.env.TOTAL_ANALYZE_BUDGET_MS || 135000);

const DESKTOP_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
const MOBILE_UA = 'Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36';

/**
 * Race a promise against a timeout and always clear the timer once settled.
 */
function withTimeout(promise, ms, label) {
  let timerId;
  const timeoutPromise = new Promise((_, reject) => {
    timerId = setTimeout(() => {
      reject(new Error(`${label} timed out after ${Math.round(ms / 1000)}s`));
    }, ms);
  });

  return Promise.race([promise, timeoutPromise]).finally(() => {
    clearTimeout(timerId);
  });
}

async function prewarmPage(port, targetUrl, userAgent, signal) {
  if (signal && signal.aborted) {
    throw Object.assign(new Error('Scan aborted'), { name: 'AbortError' });
  }

  const cdp = await CDP({ port });
  try {
    await cdp.Network.enable();
    await cdp.Network.setUserAgentOverride({ userAgent });
    await cdp.Page.enable();

    await cdp.Page.addScriptToEvaluateOnNewDocument({
      source: `
        Object.defineProperty(navigator, 'webdriver', {get: () => undefined});
        window.chrome = { runtime: {}, loadTimes: function(){}, csi: function(){} };
        Object.defineProperty(navigator, 'plugins', {get: () => [1,2,3,4,5]});
        Object.defineProperty(navigator, 'languages', {get: () => ['en-US','en']});
      `,
    });

    await cdp.Page.navigate({ url: targetUrl });

    await new Promise((resolve, reject) => {
      let resolved = false;
      const done = (err) => {
        if (resolved) return;
        resolved = true;
        clearTimeout(timeout);
        if (signal && onAbort) signal.removeEventListener('abort', onAbort);
        if (err) reject(err);
        else resolve();
      };
      const timeout = setTimeout(() => done(), 12000);
      const onAbort = () => done(Object.assign(new Error('Scan aborted'), { name: 'AbortError' }));
      if (signal) signal.addEventListener('abort', onAbort, { once: true });

      cdp.Page.loadEventFired(() => {
        setTimeout(() => done(), 2500);
      });
    });
  } finally {
    try { await cdp.close(); } catch (_) { /* ignore */ }
  }
}

async function defaultRunLighthouse({ validatedTarget, strategy, categories, usePrewarm, scanId, timeoutMs, signal }) {
  if (signal && signal.aborted) {
    throw Object.assign(new Error('Scan aborted'), { name: 'AbortError' });
  }

  let chrome;
  let aborted = false;

  const killChrome = async () => {
    if (chrome) {
      const instance = chrome;
      chrome = null;
      try { await instance.kill(); } catch (_) { /* ignore */ }
    }
  };

  const onAbort = () => {
    aborted = true;
    killChrome();
  };
  if (signal) signal.addEventListener('abort', onAbort, { once: true });

  try {
    const userAgent = strategy === 'desktop' ? DESKTOP_UA : MOBILE_UA;
    const chromeFlags = [
      '--headless=new',
      '--no-sandbox',
      '--disable-gpu',
      '--disable-dev-shm-usage',
      '--disable-extensions',
      '--no-first-run',
      '--disable-blink-features=AutomationControlled',
    ];

    // Never ignore TLS certificate errors for public websites.
    // Only allow it when explicitly permitted for local development targets.
    if (process.env.ALLOW_LOCAL_DEV_INSECURE_TLS === 'true' && validatedTarget.isPrivateTarget) {
      chromeFlags.push('--ignore-certificate-errors');
    }

    chrome = await withTimeout(
      chromeLauncher.launch({ chromeFlags }),
      25000,
      'Chrome launch'
    );

    if (aborted || (signal && signal.aborted)) {
      throw Object.assign(new Error('Scan aborted'), { name: 'AbortError' });
    }

    console.log(`[${scanId}] Chrome launched on port ${chrome.port} (prewarm=${usePrewarm})`);

    if (usePrewarm) {
      await withTimeout(
        prewarmPage(chrome.port, validatedTarget.url, userAgent, signal),
        16000,
        'Page prewarm'
      );
    }

    const options = {
      logLevel: 'error',
      output: 'json',
      port: chrome.port,
      maxWaitForLoad: 45000,
      disableStorageReset: Boolean(usePrewarm),
      onlyCategories: categories,
    };

    const config = strategy === 'desktop' ? desktopConfig : undefined;

    const result = await withTimeout(
      lighthouse(validatedTarget.url, options, config),
      timeoutMs,
      'Lighthouse analysis'
    );

    if (!result || !result.lhr) {
      throw new Error('Lighthouse returned empty result');
    }

    return result.lhr;
  } finally {
    if (signal) signal.removeEventListener('abort', onAbort);
    await killChrome();
  }
}

function createApp(deps = {}) {
  const app = express();
  const activeScans = new Map();
  const scansRepo = deps.scansRepo || createScansRepository();
  const runLighthouseFn = deps.runLighthouseFn || defaultRunLighthouse;
  const runSecurityFn = deps.runSecurityFn || runSecurityAudit;
  const validateTargetFn = deps.validateTargetFn || validateTarget;
  const virusTotal = deps.virusTotal || createVirusTotalService();
  const threatIntelCoordinator = deps.threatIntelCoordinator || createThreatIntelCoordinator({
    vtService: virusTotal,
    localService: deps.localThreatIntel,
  });
  const fileScanner = deps.fileScanner || createFileMalwareScanner();

  app.disable('x-powered-by');
  app.use(express.json({ limit: '25mb' }));

  // Basic security headers for SecurePage itself
  app.use((req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'SAMEORIGIN');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    next();
  });

  // Explicit CORS allowlist only if CORS_ORIGINS is configured; same-origin by default (no wildcard)
  const allowedOrigins = (process.env.CORS_ORIGINS || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  if (allowedOrigins.length > 0) {
    app.use((req, res, next) => {
      const origin = req.headers.origin;
      if (origin && allowedOrigins.includes(origin)) {
        res.setHeader('Access-Control-Allow-Origin', origin);
        res.setHeader('Vary', 'Origin');
        res.setHeader('Access-Control-Allow-Methods', 'GET, POST, DELETE, OPTIONS');
        res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
      }
      if (req.method === 'OPTIONS') return res.sendStatus(204);
      next();
    });
  }

  app.use(express.static(path.join(__dirname, 'public')));

  // Serve official Lighthouse report ESM bundle directly from node_modules
  app.get('/lighthouse/bundle.esm.js', (req, res) => {
    res.sendFile(path.join(__dirname, 'node_modules', 'lighthouse', 'dist', 'report', 'bundle.esm.js'));
  });

  const scanLimiter = deps.scanLimiter || createRateLimiter({
    windowMs: 60000,
    maxRequests: Number(process.env.RATE_LIMIT_SCANS_PER_MIN || 15),
    message: 'Rate limit exceeded for scans. Please wait a minute and try again.',
  });

  const apiLimiter = deps.apiLimiter || createRateLimiter({
    windowMs: 60000,
    maxRequests: Number(process.env.RATE_LIMIT_API_PER_MIN || 60),
    message: 'Too many API requests. Please slow down.',
  });

  // Combined Performance + Security Analysis
  app.get('/api/analyze', scanLimiter, async (req, res) => {
    const rawUrl = req.query.url;
    const strategy = req.query.strategy === 'desktop' ? 'desktop' : 'mobile';
    const categories = (req.query.category || 'performance,accessibility,best-practices,seo')
      .split(',')
      .map((c) => c.trim())
      .filter(Boolean);
    const requestedPrewarm = req.query.prewarm === 'true' || req.query.prewarm === '1';

    if (!rawUrl) {
      return res.status(400).json({ error: 'URL parameter is required' });
    }

    let validatedTarget;
    try {
      validatedTarget = await validateTargetFn(rawUrl);
    } catch (err) {
      return res.status(400).json({ error: err.message });
    }

    if (activeScans.size >= MAX_CONCURRENT) {
      return res.status(429).json({ error: 'Too many concurrent scans. Please try again shortly.' });
    }

    const scanId = `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
    const abortController = new AbortController();
    activeScans.set(scanId, true);

    const onClose = () => {
      if (!res.writableEnded) {
        console.log(`[${scanId}] Client disconnected — aborting scan`);
        abortController.abort();
      }
    };
    res.on('close', onClose);

    const startedAt = Date.now();
    let usedPrewarm = requestedPrewarm;

    try {
      console.log(`[${scanId}] Starting SecurePage analysis: ${validatedTarget.url} (${strategy})`);

      const securityPromise = runSecurityFn(validatedTarget.url, {
        signal: abortController.signal,
      }).catch((err) => {
        if (err.name === 'AbortError') throw err;
        return { error: err.message, score: null, findings: [] };
      });

      const threatIntelPromise = threatIntelCoordinator.lookupThreatIntelligence(validatedTarget.url, {
        signal: abortController.signal,
      }).catch((err) => {
        if (err.name === 'AbortError') throw err;
        return {
          source: 'VirusTotal API v3',
          available: false,
          reportFound: false,
          threatStatus: 'Unknown',
          score: null,
          error: err.message,
        };
      });

      const runPerf = async () => {
        let lhr = await runLighthouseFn({
          validatedTarget,
          strategy,
          categories,
          usePrewarm: requestedPrewarm,
          scanId,
          timeoutMs: LIGHTHOUSE_TIMEOUT_MS,
          signal: abortController.signal,
        });

        const elapsed = Date.now() - startedAt;
        const remaining = TOTAL_ANALYZE_BUDGET_MS - elapsed;
        const runtimeError = lhr.runtimeError;
        const shouldRetryPrewarm =
          !requestedPrewarm &&
          !abortController.signal.aborted &&
          remaining > 45000 &&
          runtimeError &&
          (runtimeError.code === 'ERRORED_DOCUMENT_REQUEST' || runtimeError.code === 'CHROME_INTERSTITIAL_ERROR');

        if (shouldRetryPrewarm) {
          console.log(`[${scanId}] Cold load hit ${runtimeError.code}, retrying with prewarm (${Math.round(remaining / 1000)}s left)...`);
          usedPrewarm = true;
          lhr = await runLighthouseFn({
            validatedTarget,
            strategy,
            categories,
            usePrewarm: true,
            scanId,
            timeoutMs: Math.min(LIGHTHOUSE_TIMEOUT_MS, remaining),
            signal: abortController.signal,
          });
        }

        return lhr;
      };

      const [lhr, security, threatIntel] = await Promise.all([runPerf(), securityPromise, threatIntelPromise]);

      if (abortController.signal.aborted || res.writableEnded) {
        return;
      }

      const finalUrl = lhr.finalDisplayedUrl || lhr.finalUrl || validatedTarget.url;
      const combinedRisk = buildCombinedRiskSummary({
        security: security.error ? null : security,
        threatIntel,
        lhr,
      });

      // Save to MySQL (or session memory if DB unconfigured)
      let dbSave = { saved: false };
      try {
        dbSave = await scansRepo.saveScan({
          url: finalUrl,
          strategy,
          prewarmed: usedPrewarm,
          lhr,
          security: security.error ? null : security,
        });
      } catch (_) { /* non-fatal */ }

      console.log(`[${scanId}] Analysis complete for ${finalUrl} (prewarmed=${usedPrewarm})`);
      res.json({
        lhr,
        security,
        threatIntel,
        combinedRisk,
        prewarmed: usedPrewarm,
        finalUrl,
        scanId: dbSave.saved ? dbSave.id : (dbSave.sessionId || null),
        storageMode: dbSave.storageMode || 'none',
      });
    } catch (err) {
      if (err.name === 'AbortError' || abortController.signal.aborted) {
        if (!res.headersSent && !res.writableEnded) {
          res.status(499).json({ error: 'Scan cancelled' });
        }
        return;
      }
      console.error(`[${scanId}] Error:`, err.message);
      if (!res.headersSent) {
        res.status(500).json({ error: 'Analysis failed: ' + err.message });
      }
    } finally {
      res.off('close', onClose);
      activeScans.delete(scanId);
    }
  });

  // Standalone Security-only Analysis endpoint
  app.get('/api/security', scanLimiter, async (req, res) => {
    const rawUrl = req.query.url;
    if (!rawUrl) {
      return res.status(400).json({ error: 'URL parameter is required' });
    }

    const abortController = new AbortController();
    const onClose = () => {
      if (!res.writableEnded) abortController.abort();
    };
    res.on('close', onClose);

    try {
      const validated = await validateTargetFn(rawUrl);
      const [security, threatIntel] = await Promise.all([
        runSecurityFn(validated.url, { signal: abortController.signal }),
        threatIntelCoordinator.lookupThreatIntelligence(validated.url, { signal: abortController.signal }).catch(() => ({
          source: 'Local Threat Intelligence Feeds',
          available: false,
          reportFound: false,
          threatStatus: 'Unknown',
          score: null,
        })),
      ]);
      if (abortController.signal.aborted || res.writableEnded) return;
      const combinedRisk = buildCombinedRiskSummary({ security, threatIntel });
      res.json({ security, threatIntel, combinedRisk });
    } catch (err) {
      if (err.name === 'AbortError') return;
      const isBadInput = /protocol|Invalid URL|blocked|DNS|required|credentials|port/i.test(err.message);
      res.status(isBadInput ? 400 : 500).json({ error: err.message });
    } finally {
      res.off('close', onClose);
    }
  });

  // Threat Intelligence lookup (Local file feeds by default; optional VirusTotal if API key configured)
  app.get('/api/threat-intel', apiLimiter, async (req, res) => {
    const rawUrl = req.query.url;
    if (!rawUrl) {
      return res.status(400).json({ error: 'URL parameter is required' });
    }

    const abortController = new AbortController();
    const onClose = () => { if (!res.writableEnded) abortController.abort(); };
    res.on('close', onClose);

    try {
      const validated = await validateTargetFn(rawUrl);
      const threatIntel = await threatIntelCoordinator.lookupThreatIntelligence(validated.url, {
        signal: abortController.signal,
        bypassCache: req.query.refresh === '1',
      });
      if (abortController.signal.aborted || res.writableEnded) return;
      res.json({ threatIntel });
    } catch (err) {
      if (err.name === 'AbortError') return;
      const isBadInput = /protocol|Invalid URL|blocked|DNS|required|credentials|port/i.test(err.message);
      res.status(isBadInput ? 400 : 500).json({ error: err.message });
    } finally {
      res.off('close', onClose);
    }
  });

  // Local Threat Intelligence Feed management (zero external APIs)
  app.get('/api/threat-intel/feeds', apiLimiter, (req, res) => {
    res.json({ feeds: threatIntelCoordinator.localService.getFeedSummary() });
  });

  app.post('/api/threat-intel/indicators', apiLimiter, (req, res) => {
    try {
      const entry = threatIntelCoordinator.localService.addCustomIndicator(req.body || {});
      res.status(201).json({ entry, feeds: threatIntelCoordinator.localService.getFeedSummary() });
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  app.delete('/api/threat-intel/indicators/:domain', apiLimiter, (req, res) => {
    const removed = threatIntelCoordinator.localService.removeCustomIndicator(req.params.domain);
    if (!removed) return res.status(404).json({ error: 'Indicator not found' });
    res.json({ deleted: true, feeds: threatIntelCoordinator.localService.getFeedSummary() });
  });

  // Static File Malware Scanner (in-memory only, max 10MB, never writes to disk or executes)
  app.post(
    '/api/scan-file',
    scanLimiter,
    express.raw({ type: 'application/octet-stream', limit: '10mb' }),
    (req, res) => {
      try {
        let buffer;
        let rawName = req.headers['x-file-name'] || 'uploaded-file.bin';
        try {
          rawName = decodeURIComponent(String(rawName));
        } catch (_) { /* keep rawName */ }

        if (Buffer.isBuffer(req.body)) {
          buffer = req.body;
        } else if (req.body && typeof req.body === 'object' && req.body.contentBase64) {
          rawName = req.body.filename || rawName;
          buffer = Buffer.from(String(req.body.contentBase64), 'base64');
        } else {
          return res.status(400).json({ error: 'File payload is required (application/octet-stream or contentBase64)' });
        }

        const result = fileScanner.scanBuffer({ filename: rawName, buffer });
        res.json({ result });
      } catch (err) {
        const isBadInput = /empty|required/i.test(err.message);
        res.status(isBadInput ? 400 : 500).json({ error: err.message });
      }
    }
  );

  // Explicit user-confirmed VirusTotal URL submission (POST /api/v3/urls)
  app.post('/api/threat-intel/scan', scanLimiter, async (req, res) => {
    const rawUrl = req.body && req.body.url;
    const confirmShare = Boolean(req.body && req.body.confirmShare);
    if (!rawUrl) {
      return res.status(400).json({ error: 'URL is required' });
    }
    if (!confirmShare) {
      return res.status(400).json({ error: 'Explicit user confirmation (confirmShare: true) is required before submitting a URL to VirusTotal.' });
    }

    try {
      const validated = await validateTargetFn(rawUrl);
      const submission = await virusTotal.submitUrlForAnalysis(validated.url, { confirmShare: true });
      if (submission.status === 'duplicate_prevented') {
        return res.status(429).json({ error: submission.message, submission });
      }
      if (submission.error) {
        const code = submission.status === 'rate_limited' ? 429 : 502;
        return res.status(code).json({ error: submission.error, submission });
      }
      res.json({ submission });
    } catch (err) {
      const isBadInput = /protocol|Invalid URL|blocked|DNS|required|credentials|port|sensitive|confirm/i.test(err.message);
      res.status(isBadInput ? 400 : 500).json({ error: err.message });
    }
  });

  // Retrieve VirusTotal analysis status (GET /api/v3/analyses/{id})
  app.get('/api/threat-intel/analysis/:id', apiLimiter, async (req, res) => {
    try {
      const analysis = await virusTotal.getAnalysisStatus(req.params.id, {
        targetUrl: req.query.url || null,
      });
      if (analysis.error) {
        return res.status(analysis.status === 'rate_limited' ? 429 : 502).json({ error: analysis.error, analysis });
      }
      res.json({ analysis });
    } catch (err) {
      res.status(500).json({ error: err.message });
    }
  });

  // Export official standalone Lighthouse HTML report
  app.post('/api/export-html', apiLimiter, (req, res) => {
    try {
      const lhr = req.body && req.body.lhr;
      if (!lhr || !lhr.categories) {
        return res.status(400).json({ error: 'Valid Lighthouse report JSON is required' });
      }
      const html = ReportGenerator.generateReportHtml(lhr);
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      res.send(html);
    } catch (err) {
      res.status(500).json({ error: 'Failed to generate HTML report: ' + err.message });
    }
  });

  // Export Executive Security Assessment HTML report
  app.post('/api/reports/security-html', apiLimiter, (req, res) => {
    try {
      const { security, lhr, threatIntel, combinedRisk } = req.body || {};
      if (!security) {
        return res.status(400).json({ error: 'Security assessment JSON is required' });
      }
      const html = generateSecurityHtmlReport({ security, lhr, threatIntel, combinedRisk });
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      res.send(html);
    } catch (err) {
      res.status(500).json({ error: 'Failed to generate security HTML report: ' + err.message });
    }
  });

  // Export Executive Security Assessment PDF report
  app.post('/api/reports/security-pdf', apiLimiter, (req, res) => {
    try {
      const { security, lhr, threatIntel, combinedRisk } = req.body || {};
      if (!security) {
        return res.status(400).json({ error: 'Security assessment JSON is required' });
      }
      const pdfBuf = generateSecurityPdfBuffer({ security, lhr, threatIntel, combinedRisk });
      res.setHeader('Content-Type', 'application/pdf');
      res.setHeader('Content-Disposition', 'attachment; filename="securepage-security-report.pdf"');
      res.send(pdfBuf);
    } catch (err) {
      res.status(500).json({ error: 'Failed to generate security PDF report: ' + err.message });
    }
  });

  // Findings Explorer endpoint
  app.get('/api/findings', apiLimiter, async (req, res) => {
    try {
      const result = await scansRepo.listFindings({
        severity: req.query.severity || '',
        category: req.query.category || '',
        website: req.query.website || '',
        status: req.query.status || '',
        date: req.query.date || '',
      });
      res.json(result);
    } catch (err) {
      res.status(500).json({ error: err.message, findings: [] });
    }
  });

  // Scan Comparison endpoint
  app.get('/api/compare', apiLimiter, async (req, res) => {
    const { baseId, targetId } = req.query;
    if (!baseId || !targetId) {
      return res.status(400).json({ error: 'Both baseId and targetId query parameters are required' });
    }
    try {
      const [baseRes, targetRes] = await Promise.all([
        scansRepo.getScanById(baseId),
        scansRepo.getScanById(targetId),
      ]);
      if (!baseRes.scan || !targetRes.scan) {
        return res.status(404).json({ error: 'One or both scans could not be found' });
      }
      const comparison = compareScans(baseRes.scan, targetRes.scan);
      await scansRepo.saveComparison(comparison).catch(() => {});
      res.json({ comparison });
    } catch (err) {
      res.status(500).json({ error: err.message });
    }
  });

  // MySQL / Session Scan History endpoints
  app.get('/api/history', apiLimiter, async (req, res) => {
    try {
      const result = await scansRepo.listScans({
        limit: req.query.limit,
        offset: req.query.offset,
        website: req.query.website || '',
      });
      res.json(result);
    } catch (err) {
      res.status(500).json({ dbConnected: false, error: err.message, scans: [] });
    }
  });

  app.get('/api/history/:id', apiLimiter, async (req, res) => {
    try {
      const result = await scansRepo.getScanById(req.params.id);
      if (!result.scan) {
        return res.status(404).json({ error: 'Scan not found' });
      }
      res.json(result);
    } catch (err) {
      res.status(500).json({ error: err.message });
    }
  });

  app.delete('/api/history/:id', apiLimiter, async (req, res) => {
    try {
      const result = await scansRepo.deleteScan(req.params.id);
      if (!result.deleted) {
        return res.status(404).json({ error: 'Scan not found' });
      }
      res.json({ deleted: true });
    } catch (err) {
      res.status(500).json({ error: err.message });
    }
  });

  // Health check
  app.get('/api/health', async (req, res) => {
    const db = await scansRepo.getStatus().catch((e) => ({ connected: false, error: e.message }));
    res.json({
      status: 'ok',
      service: 'SecurePage',
      activeScans: activeScans.size,
      maxConcurrent: MAX_CONCURRENT,
      dbConnected: db.connected,
    });
  });

  // Serve frontend for all other routes
  app.get('*', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'index.html'));
  });

  app.locals.scansRepo = scansRepo;
  return app;
}

if (require.main === module) {
  const PORT = process.env.PORT || 3000;
  const app = createApp();
  const server = app.listen(PORT, () => {
    console.log(`SecurePage running at http://localhost:${PORT}`);
  });

  const shutdown = async () => {
    server.close(async () => {
      try { await app.locals.scansRepo.close(); } catch (_) { /* ignore */ }
      process.exit(0);
    });
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

module.exports = { createApp, withTimeout };
