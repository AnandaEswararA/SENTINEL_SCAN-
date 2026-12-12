/**
 * Combined Risk Assessment Summary
 * Keeps Configuration Security, VirusTotal Threat Intelligence, and Performance scores strictly separate
 * while providing a transparent combined risk classification without double-counting.
 */
function buildCombinedRiskSummary({ security = null, threatIntel = null, lhr = null } = {}) {
  const configScore = typeof security?.score === 'number' ? security.score : null;
  const vtScore = typeof threatIntel?.score === 'number' ? threatIntel.score : null;
  const perfScore = typeof lhr?.categories?.performance?.score === 'number'
    ? Math.round(lhr.categories.performance.score * 100)
    : null;

  const vtStatus = threatIntel?.threatStatus || 'Unknown';
  const factors = [];

  if (vtStatus === 'Malicious') {
    factors.push(`VirusTotal flagged ${threatIntel.stats?.malicious || 1} malicious detection(s)`);
  } else if (vtStatus === 'Suspicious') {
    factors.push(`VirusTotal flagged ${threatIntel.stats?.suspicious || 1} suspicious detection(s)`);
  } else if (vtStatus === 'No detections') {
    factors.push('VirusTotal reported 0 malicious/suspicious detections');
  } else {
    factors.push('VirusTotal threat intelligence is Unknown / unavailable');
  }

  if (configScore !== null) {
    factors.push(`SecurePage configuration score is ${configScore}/100 (${security.rating})`);
  }

  // Transparent rule-based overall risk level (without mutating individual scores)
  let overallRiskLevel = 'Informational';
  let overallTier = 'info';

  if (vtStatus === 'Malicious' || (configScore !== null && configScore < 40)) {
    overallRiskLevel = 'Critical Risk';
    overallTier = 'serious';
  } else if (vtStatus === 'Suspicious' || (configScore !== null && configScore < 60)) {
    overallRiskLevel = 'High Risk';
    overallTier = 'warning';
  } else if (configScore !== null && configScore < 85) {
    overallRiskLevel = 'Moderate Risk';
    overallTier = 'needs-improvement';
  } else if (configScore !== null && configScore >= 85) {
    overallRiskLevel = 'Low Risk';
    overallTier = 'good';
  }

  return {
    overallRiskLevel,
    overallTier,
    separateScores: {
      configurationSecurity: configScore,
      threatIntelligence: vtScore,
      performance: perfScore,
    },
    threatStatus: vtStatus,
    factors,
    scoringRuleSummary:
      'Configuration Security (0-100), VirusTotal Threat Intelligence (0-100 or Unknown), and Lighthouse Performance (0-100) are calculated independently and never added together. Overall risk escalates if either VirusTotal flags threats or Configuration Security falls below thresholds.',
    disclaimer:
      'Combined risk reflects observable configuration posture plus external third-party VirusTotal intelligence, and does not certify a site is completely safe or compromised.',
  };
}

module.exports = { buildCombinedRiskSummary };
