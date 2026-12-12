/**
 * Module 3.B: Security Scan Comparator
 * Compares two scans (baseline vs target) to highlight newly discovered, resolved, and unchanged findings.
 */
function normalizeFindingKey(finding) {
  return finding.findingKey || finding.id || `${finding.category || 'sec'}::${finding.title || ''}`;
}

function compareScans(baseScan, targetScan) {
  if (!baseScan || !targetScan) {
    throw new Error('Both baseScan and targetScan are required for comparison');
  }

  const baseFindings = Array.isArray(baseScan.findings) ? baseScan.findings : [];
  const targetFindings = Array.isArray(targetScan.findings) ? targetScan.findings : [];

  const baseMap = new Map();
  for (const f of baseFindings) {
    baseMap.set(normalizeFindingKey(f), f);
  }

  const targetMap = new Map();
  for (const f of targetFindings) {
    targetMap.set(normalizeFindingKey(f), f);
  }

  const newFindings = [];
  const unchangedFindings = [];
  const resolvedFindings = [];

  for (const [key, f] of targetMap.entries()) {
    if (baseMap.has(key)) {
      unchangedFindings.push({ ...f, comparisonStatus: 'Unchanged' });
    } else {
      newFindings.push({ ...f, comparisonStatus: 'New' });
    }
  }

  for (const [key, f] of baseMap.entries()) {
    if (!targetMap.has(key)) {
      resolvedFindings.push({ ...f, comparisonStatus: 'Resolved' });
    }
  }

  const baseScore = typeof baseScan.securityScore === 'number'
    ? baseScan.securityScore
    : (typeof baseScan.score === 'number' ? baseScan.score : 0);
  const targetScore = typeof targetScan.securityScore === 'number'
    ? targetScan.securityScore
    : (typeof targetScan.score === 'number' ? targetScan.score : 0);
  const scoreDelta = targetScore - baseScore;

  const improvements = [];
  if (!baseScan.ssl?.certificateValid && targetScan.ssl?.certificateValid) {
    improvements.push('SSL/TLS certificate validation improved to Valid');
  }
  const baseGoodHeaders = baseScan.headers?.summary?.good ?? 0;
  const targetGoodHeaders = targetScan.headers?.summary?.good ?? 0;
  if (targetGoodHeaders > baseGoodHeaders) {
    improvements.push(`Strong security headers increased from ${baseGoodHeaders} to ${targetGoodHeaders}`);
  }
  const baseInsecureCookies = baseScan.cookies?.insecureCount ?? 0;
  const targetInsecureCookies = targetScan.cookies?.insecureCount ?? 0;
  if (targetInsecureCookies < baseInsecureCookies) {
    improvements.push(`Insecure cookie count reduced from ${baseInsecureCookies} to ${targetInsecureCookies}`);
  }
  if (resolvedFindings.length > 0) {
    improvements.push(`${resolvedFindings.length} previously detected issue(s) resolved`);
  }

  return {
    baseScan: {
      id: baseScan.id ?? null,
      url: baseScan.url || baseScan.finalUrl || baseScan.requestedUrl,
      scannedAt: baseScan.scannedAt || baseScan.analyzedAt || null,
      securityScore: baseScore,
    },
    targetScan: {
      id: targetScan.id ?? null,
      url: targetScan.url || targetScan.finalUrl || targetScan.requestedUrl,
      scannedAt: targetScan.scannedAt || targetScan.analyzedAt || null,
      securityScore: targetScore,
    },
    scoreDelta,
    summary: {
      newCount: newFindings.length,
      resolvedCount: resolvedFindings.length,
      unchangedCount: unchangedFindings.length,
    },
    newFindings,
    resolvedFindings,
    unchangedFindings,
    improvements,
  };
}

module.exports = { compareScans };
