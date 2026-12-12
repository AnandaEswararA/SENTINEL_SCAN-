const { enrichFinding } = require('./remediation');

/**
 * Module G: Website Risk Assessment Engine
 * Transparent rule-based 0–100 security configuration scoring with severity deductions.
 */
const SEVERITY_DEDUCTIONS = {
  Critical: 30,
  High: 15,
  Medium: 8,
  Low: 4,
  Informational: 0,
};

const SEVERITY_ORDER = {
  Critical: 0,
  High: 1,
  Medium: 2,
  Low: 3,
  Informational: 4,
};

function getRatingForScore(score) {
  if (score >= 85) return { label: 'Good', tier: 'good' };
  if (score >= 60) return { label: 'Needs improvement', tier: 'needs-improvement' };
  if (score >= 40) return { label: 'Warning', tier: 'warning' };
  return { label: 'Serious issue', tier: 'serious' };
}

function calculateSecurityScore(rawFindings = []) {
  let score = 100;
  const counts = {
    Critical: 0,
    High: 0,
    Medium: 0,
    Low: 0,
    Informational: 0,
  };

  const scoredFindings = rawFindings.map((finding) => {
    const severity = SEVERITY_DEDUCTIONS[finding.severity] !== undefined
      ? finding.severity
      : 'Informational';
    const penalty = SEVERITY_DEDUCTIONS[severity];
    counts[severity] += 1;
    score -= penalty;

    return enrichFinding({
      ...finding,
      severity,
      status: finding.status || 'Open',
      scoreImpact: penalty > 0 ? -penalty : 0,
    });
  });

  scoredFindings.sort((a, b) => (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9));
  const finalScore = Math.max(0, Math.min(100, score));
  const rating = getRatingForScore(finalScore);

  return {
    score: finalScore,
    rating: rating.label,
    tier: rating.tier,
    totalDeduction: 100 - finalScore,
    scoringRules: SEVERITY_DEDUCTIONS,
    severityCounts: counts,
    findings: scoredFindings,
    disclaimer: 'This score evaluates observable TLS, HTTP header, cookie, and configuration hygiene only. A high score does not guarantee a website is secure or free of application vulnerabilities.',
  };
}

module.exports = {
  calculateSecurityScore,
  getRatingForScore,
  SEVERITY_DEDUCTIONS,
};
