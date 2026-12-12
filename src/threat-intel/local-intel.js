const fs = require('fs');
const path = require('path');
const net = require('net');
const { parseAndValidateUrl } = require('../security/url-validator');

const DEFAULT_DATA_DIR = path.join(__dirname, '..', '..', 'data', 'threat-intel');

function safeReadJson(filePath, fallback) {
  try {
    const raw = fs.readFileSync(filePath, 'utf8');
    return JSON.parse(raw);
  } catch (_) {
    return fallback;
  }
}

function matchesDomainOrParent(hostname, targetDomain) {
  const h = String(hostname || '').toLowerCase().replace(/\.$/, '');
  const d = String(targetDomain || '').toLowerCase().replace(/\.$/, '');
  if (!h || !d) return false;
  return h === d || h.endsWith(`.${d}`);
}

function createLocalThreatIntelService(options = {}) {
  const dataDir = options.dataDir || DEFAULT_DATA_DIR;

  function loadFeeds() {
    const maliciousFeed = safeReadJson(path.join(dataDir, 'malicious-domains.json'), { domains: [], updatedAt: null });
    const customFeed = safeReadJson(path.join(dataDir, 'custom-blocklist.json'), { domains: [], updatedAt: null });
    const patternsFeed = safeReadJson(path.join(dataDir, 'suspicious-patterns.json'), {
      highRiskTlds: [],
      phishingHostKeywords: [],
      suspiciousPathPatterns: [],
      urlShortenerHosts: [],
    });
    const trustedFeed = safeReadJson(path.join(dataDir, 'trusted-domains.json'), { domains: [] });

    return { maliciousFeed, customFeed, patternsFeed, trustedFeed };
  }

  function getFeedSummary() {
    const { maliciousFeed, customFeed, patternsFeed, trustedFeed } = loadFeeds();
    return {
      dataDir: 'data/threat-intel',
      maliciousDomainsCount: (maliciousFeed.domains || []).length,
      customDomainsCount: (customFeed.domains || []).length,
      patternRulesCount:
        (patternsFeed.suspiciousPathPatterns || []).length +
        (patternsFeed.phishingHostKeywords || []).length +
        (patternsFeed.highRiskTlds || []).length,
      trustedDomainsCount: (trustedFeed.domains || []).length,
      customDomains: customFeed.domains || [],
      maliciousSample: (maliciousFeed.domains || []).slice(0, 10),
      updatedAt: maliciousFeed.updatedAt || customFeed.updatedAt || null,
    };
  }

  function addCustomIndicator({ domain, classification = 'Analyst Blocklist Indicator', severity = 'Malicious', notes = '' }) {
    const cleanDomain = String(domain || '')
      .trim()
      .toLowerCase()
      .replace(/^https?:\/\//, '')
      .split('/')[0]
      .split(':')[0]
      .replace(/\.$/, '');

    if (!cleanDomain || cleanDomain.length > 253 || !/^[a-z0-9.-]+$/.test(cleanDomain)) {
      throw new Error('Invalid domain format for local indicator');
    }

    const sev = severity === 'Suspicious' ? 'Suspicious' : 'Malicious';
    const filePath = path.join(dataDir, 'custom-blocklist.json');
    const current = safeReadJson(filePath, {
      feedName: 'SecurePage Custom Analyst Blocklist',
      version: '1.0.0',
      updatedAt: new Date().toISOString().slice(0, 10),
      domains: [],
    });

    const list = Array.isArray(current.domains) ? current.domains : [];
    if (list.some((d) => d.domain === cleanDomain)) {
      throw new Error(`Domain "${cleanDomain}" is already in custom-blocklist.json`);
    }

    const entry = {
      domain: cleanDomain,
      classification: String(classification || 'Analyst Blocklist Indicator').slice(0, 80),
      severity: sev,
      source: 'Custom Analyst Blocklist',
      notes: String(notes || 'Added by local analyst').slice(0, 200),
      addedAt: new Date().toISOString(),
    };

    list.push(entry);
    current.domains = list;
    current.updatedAt = new Date().toISOString().slice(0, 10);

    fs.mkdirSync(dataDir, { recursive: true });
    fs.writeFileSync(filePath, JSON.stringify(current, null, 2) + '\n', 'utf8');
    return entry;
  }

  function removeCustomIndicator(domain) {
    const cleanDomain = String(domain || '').trim().toLowerCase();
    const filePath = path.join(dataDir, 'custom-blocklist.json');
    const current = safeReadJson(filePath, { domains: [] });
    const before = (current.domains || []).length;
    current.domains = (current.domains || []).filter((d) => d.domain !== cleanDomain);
    if (current.domains.length === before) return false;
    current.updatedAt = new Date().toISOString().slice(0, 10);
    fs.writeFileSync(filePath, JSON.stringify(current, null, 2) + '\n', 'utf8');
    return true;
  }

  function analyze(rawUrl) {
    const { parsedUrl, port } = parseAndValidateUrl(rawUrl);
    const hostname = parsedUrl.hostname.replace(/^\[|\]$/g, '').toLowerCase();
    const pathAndQuery = `${parsedUrl.pathname}${parsedUrl.search}`;

    const { maliciousFeed, customFeed, patternsFeed, trustedFeed } = loadFeeds();
    const matchedRules = [];
    const engineResults = [];

    // Engine 1: Local Malicious Domain Feed
    const feedMatches = (maliciousFeed.domains || []).filter((entry) =>
      matchesDomainOrParent(hostname, entry.domain)
    );
    if (feedMatches.length > 0) {
      for (const m of feedMatches) {
        matchedRules.push({
          engine: 'Local Malicious Domain Feed',
          severity: m.severity === 'Suspicious' ? 'Suspicious' : 'Malicious',
          classification: m.classification || 'Blocklisted Domain',
          evidence: `Matched domain entry "${m.domain}" in malicious-domains.json (${m.source || 'local feed'})`,
          description: m.notes || 'Domain matches local threat indicator list.',
        });
      }
      engineResults.push({ engine: 'Local Malicious Domain Feed', verdict: feedMatches[0].severity || 'Malicious' });
    } else {
      engineResults.push({ engine: 'Local Malicious Domain Feed', verdict: 'Harmless' });
    }

    // Engine 2: Custom Analyst Blocklist
    const customMatches = (customFeed.domains || []).filter((entry) =>
      matchesDomainOrParent(hostname, entry.domain)
    );
    if (customMatches.length > 0) {
      for (const m of customMatches) {
        matchedRules.push({
          engine: 'Custom Analyst Blocklist',
          severity: m.severity === 'Suspicious' ? 'Suspicious' : 'Malicious',
          classification: m.classification || 'Custom Blocklist',
          evidence: `Matched "${m.domain}" in custom-blocklist.json`,
          description: m.notes || 'Matched custom local blocklist indicator.',
        });
      }
      engineResults.push({ engine: 'Custom Analyst Blocklist', verdict: customMatches[0].severity || 'Malicious' });
    } else {
      engineResults.push({ engine: 'Custom Analyst Blocklist', verdict: 'Harmless' });
    }

    // Engine 3: URL Path & Payload Signatures
    let pathVerdict = 'Harmless';
    for (const rule of patternsFeed.suspiciousPathPatterns || []) {
      try {
        const re = new RegExp(rule.pattern, 'i');
        if (re.test(pathAndQuery)) {
          const sev = rule.severity === 'Malicious' ? 'Malicious' : 'Suspicious';
          if (sev === 'Malicious') pathVerdict = 'Malicious';
          else if (pathVerdict !== 'Malicious') pathVerdict = 'Suspicious';
          matchedRules.push({
            engine: 'URL Path Signatures',
            severity: sev,
            classification: rule.classification,
            evidence: `URL matched local rule "${rule.id}"`,
            description: rule.description,
          });
        }
      } catch (_) { /* ignore malformed regex */ }
    }
    engineResults.push({ engine: 'URL Path Signatures', verdict: pathVerdict });

    // Engine 4: Phishing, Homograph & TLD Heuristics
    let heuristicVerdict = 'Harmless';
    if (hostname.includes('xn--')) {
      heuristicVerdict = 'Suspicious';
      matchedRules.push({
        engine: 'Phishing & Homograph Heuristics',
        severity: 'Suspicious',
        classification: 'Punycode / IDN Homograph Indicator',
        evidence: `Hostname contains punycode prefix "xn--" (${hostname})`,
        description: 'Internationalized punycode domains can sometimes be used for lookalike homograph spoofing.',
      });
    }
    for (const tld of patternsFeed.highRiskTlds || []) {
      if (hostname.endsWith(tld.toLowerCase())) {
        heuristicVerdict = 'Suspicious';
        matchedRules.push({
          engine: 'Phishing & Homograph Heuristics',
          severity: 'Suspicious',
          classification: `High-Risk TLD (${tld})`,
          evidence: `Domain ends with commonly abused TLD "${tld}"`,
          description: 'Heuristic indicator only; verify domain ownership.',
        });
        break;
      }
    }
    for (const kw of patternsFeed.phishingHostKeywords || []) {
      if (hostname.includes(kw.toLowerCase())) {
        heuristicVerdict = 'Suspicious';
        matchedRules.push({
          engine: 'Phishing & Homograph Heuristics',
          severity: 'Suspicious',
          classification: 'Phishing Keyword in Hostname',
          evidence: `Hostname contains lure keyword "${kw}"`,
          description: 'Domains embedding credential/verification keywords in the hostname are common in phishing campaigns.',
        });
        break;
      }
    }
    if (hostname.split('.').length >= 5 && !net.isIP(hostname)) {
      heuristicVerdict = 'Suspicious';
      matchedRules.push({
        engine: 'Phishing & Homograph Heuristics',
        severity: 'Suspicious',
        classification: 'Excessive Subdomain Depth',
        evidence: `Hostname has ${hostname.split('.').length} labels (${hostname})`,
        description: 'Deeply nested subdomains are sometimes used to obscure the true registrable domain.',
      });
    }
    if ((patternsFeed.urlShortenerHosts || []).some((s) => hostname === s.toLowerCase())) {
      heuristicVerdict = 'Suspicious';
      matchedRules.push({
        engine: 'Phishing & Homograph Heuristics',
        severity: 'Suspicious',
        classification: 'URL Shortener Domain',
        evidence: `Hostname "${hostname}" is a known URL shortener`,
        description: 'Shortened links mask the true destination URL until redirected.',
      });
    }
    engineResults.push({ engine: 'Phishing & Homograph Heuristics', verdict: heuristicVerdict });

    // Engine 5: Transport & IP-Literal Reputation
    let ipPortVerdict = 'Harmless';
    if (net.isIP(hostname) && parsedUrl.protocol === 'http:') {
      ipPortVerdict = 'Suspicious';
      matchedRules.push({
        engine: 'Transport & IP-Literal Rules',
        severity: 'Suspicious',
        classification: 'Unencrypted Raw IP-Literal URL',
        evidence: `Target uses raw IP "${hostname}" over plain HTTP`,
        description: 'Direct IP HTTP endpoints lack domain identity verification and TLS encryption.',
      });
    } else if (![80, 443].includes(port)) {
      ipPortVerdict = 'Suspicious';
      matchedRules.push({
        engine: 'Transport & IP-Literal Rules',
        severity: 'Suspicious',
        classification: `Non-Standard Web Port (${port})`,
        evidence: `Target specifies port ${port}`,
        description: 'Public websites rarely serve normal traffic on non-standard ports.',
      });
    }
    engineResults.push({ engine: 'Transport & IP-Literal Rules', verdict: ipPortVerdict });

    // Engine 6: Trusted Reference Baseline (Informational)
    const isTrustedBaseline = (trustedFeed.domains || []).some((d) => matchesDomainOrParent(hostname, d));
    engineResults.push({
      engine: 'Trusted Reference Baseline',
      verdict: isTrustedBaseline ? 'Trusted Reference' : 'Undetected',
    });

    const malicious = engineResults.filter((e) => e.verdict === 'Malicious').length;
    const suspicious = engineResults.filter((e) => e.verdict === 'Suspicious').length;
    const harmless = engineResults.filter((e) => e.verdict === 'Harmless' || e.verdict === 'Trusted Reference').length;
    const undetected = engineResults.filter((e) => e.verdict === 'Undetected').length;
    const totalEngines = engineResults.length;

    let threatStatus = 'No detections';
    if (malicious > 0) threatStatus = 'Malicious';
    else if (suspicious > 0) threatStatus = 'Suspicious';

    let score = 100;
    for (const r of matchedRules) {
      score -= r.severity === 'Malicious' ? 40 : 18;
    }
    score = Math.max(0, Math.min(100, score));

    let reputation = 0;
    if (malicious > 0) reputation = -50;
    else if (suspicious > 0) reputation = -20;
    else if (isTrustedBaseline) reputation = 20;

    const statusExplanation =
      threatStatus === 'Malicious'
        ? `Matched ${malicious} local malicious indicator rule(s). Treat this target as high risk.`
        : threatStatus === 'Suspicious'
        ? `Triggered ${suspicious} local suspicious heuristic rule(s). Review matched indicators carefully.`
        : 'No malicious or suspicious indicators matched across local blocklists and heuristic rules. (Does not guarantee the site is free of external threats.)';

    const classifications = [...new Set(matchedRules.map((r) => r.classification))];
    const summary = getFeedSummary();

    return {
      source: 'Local Threat Intelligence Feeds (Offline JSON Rules)',
      mode: 'local-files',
      configured: true,
      available: true,
      reportFound: true,
      status: 'ok',
      threatStatus,
      statusExplanation,
      score,
      requestedUrl: parsedUrl.href,
      hostname,
      isTrustedBaseline,
      stats: {
        malicious,
        suspicious,
        harmless,
        undetected,
        totalEngines,
      },
      detectionRatio: `${malicious} / ${totalEngines}`,
      flaggedRatio: `${malicious + suspicious} / ${totalEngines}`,
      reputation,
      threatClassifications: classifications,
      categories: {
        'Local Blocklist': malicious > 0 ? classifications[0] : 'Clean',
        'Heuristic Engine': suspicious > 0 ? 'Flagged' : 'Clean',
        Baseline: isTrustedBaseline ? 'Trusted Reference Domain' : 'Standard',
      },
      matchedRules,
      engineResults,
      feedMetadata: {
        maliciousDomainsCount: summary.maliciousDomainsCount,
        customDomainsCount: summary.customDomainsCount,
        patternRulesCount: summary.patternRulesCount,
        trustedDomainsCount: summary.trustedDomainsCount,
        updatedAt: summary.updatedAt,
      },
      lastAnalysisDate: new Date().toISOString(),
      canSubmitScan: false,
      disclaimer:
        'Local Threat Intelligence evaluates offline JSON blocklists, custom analyst IOCs, and URL heuristics without external APIs. It is not definitive proof that a website is safe or malicious.',
    };
  }

  return {
    analyze,
    getFeedSummary,
    addCustomIndicator,
    removeCustomIndicator,
  };
}

module.exports = { createLocalThreatIntelService, matchesDomainOrParent };
