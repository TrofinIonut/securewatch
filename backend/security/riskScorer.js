const { severityRank } = require('./attackRules');

function clampScore(score) {
  return Math.max(0, Math.min(100, Math.round(score)));
}

function getHighestSeverity(values) {
  return values.reduce((highest, current) => {
    if (!current) {
      return highest;
    }

    return severityRank[current] > severityRank[highest] ? current : highest;
  }, 'low');
}

function getSeverityFromScore(score) {
  if (score >= 85) {
    return 'critical';
  }

  if (score >= 70) {
    return 'high';
  }

  if (score >= 40) {
    return 'medium';
  }

  return 'low';
}

function calculateBaseScore(ruleMatches, behaviorFindings) {
  const ruleScore = ruleMatches.reduce((max, match) => {
    return Math.max(max, Number(match.baseScore || 0));
  }, 0);

  const behaviorScore = behaviorFindings.reduce((max, finding) => {
    return Math.max(max, Number(finding.score || 0));
  }, 0);

  return Math.max(ruleScore, behaviorScore);
}

function scoreRequest({
  ruleMatches,
  behaviorFindings,
  detectionSummary,
  existingSignature,
  mlResult
}) {
  const reasons = [];

  const baseScore = calculateBaseScore(ruleMatches, behaviorFindings);

  if (baseScore > 0) {
    reasons.push(`Base detection score ${baseScore}`);
  }

  const ruleBonus = Math.min(ruleMatches.length * 4, 20);

  if (ruleBonus > 0) {
    reasons.push(`${ruleMatches.length} matched detection rule(s), +${ruleBonus}`);
  }

  const behaviorBonus = Math.min(behaviorFindings.length * 3, 15);

  if (behaviorBonus > 0) {
    reasons.push(`${behaviorFindings.length} behavioral finding(s), +${behaviorBonus}`);
  }

  let signatureBonus = 0;

  if (existingSignature) {
    signatureBonus += Math.min(Number(existingSignature.count || 1) * 4, 25);
    reasons.push(`Known attack signature seen ${existingSignature.count || 1} time(s), +${signatureBonus}`);

    if (existingSignature.autoBlock) {
      signatureBonus += 20;
      reasons.push('Known signature is marked for automatic blocking, +20');
    }
  }

  const mlProbability = Number(mlResult?.probability || 0);
  const mlBonus = mlProbability >= 0.5 ? Math.floor(mlProbability * 25) : 0;

  if (mlBonus > 0) {
    reasons.push(`Learning model probability ${Math.round(mlProbability * 100)}%, +${mlBonus}`);
  }

  const rawScore = baseScore + ruleBonus + behaviorBonus + signatureBonus + mlBonus;
  const finalScore = clampScore(rawScore);

  const evidenceSeverity = getHighestSeverity([
    detectionSummary.highestSeverity,
    ...ruleMatches.map(match => match.severity),
    ...behaviorFindings.map(finding => finding.severity)
  ]);

  const scoreSeverity = getSeverityFromScore(finalScore);

  const finalSeverity = severityRank[scoreSeverity] > severityRank[evidenceSeverity]
    ? scoreSeverity
    : evidenceSeverity;

  return {
    score: finalScore,
    severity: finalSeverity,
    baseScore,
    ruleBonus,
    behaviorBonus,
    signatureBonus,
    mlBonus,
    mlProbability,
    reasons
  };
}

module.exports = {
  scoreRequest,
  getSeverityFromScore,
  getHighestSeverity,
  clampScore
};