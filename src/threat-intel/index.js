const { createLocalThreatIntelService } = require('./local-intel');
const { createVirusTotalService } = require('./virustotal');

/**
 * Threat Intelligence Orchestrator
 * Uses local file-based threat intelligence feeds (data/threat-intel/*.json) by default with zero external APIs.
 * Optionally enriches with VirusTotal API v3 ONLY if VIRUSTOTAL_API_KEY is explicitly configured.
 */
function createThreatIntelCoordinator(options = {}) {
  const localService = options.localService || createLocalThreatIntelService(options);
  const vtService = options.vtService || createVirusTotalService(options);

  async function lookupThreatIntelligence(rawUrl, opts = {}) {
    const localResult = localService.analyze(rawUrl);

    const hasVtKey = Boolean((process.env.VIRUSTOTAL_API_KEY || '').trim()) || Boolean(options.forceVt);
    if (!hasVtKey) {
      return localResult;
    }

    const vtResult = await vtService.lookupThreatIntelligence(rawUrl, opts).catch((err) => ({
      source: 'VirusTotal API v3',
      available: false,
      reportFound: false,
      threatStatus: 'Unknown',
      score: null,
      error: err.message,
    }));

    return {
      ...localResult,
      externalVirusTotal: vtResult,
    };
  }

  return {
    lookupThreatIntelligence,
    localService,
    vtService,
  };
}

module.exports = { createThreatIntelCoordinator };
