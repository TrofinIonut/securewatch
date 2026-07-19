const { attackRules, severityRank } = require('./attackRules');
const { preview } = require('./normalizer');

function getHighestSeverity(current, incoming) {
  if (!incoming) {
    return current || 'low';
  }

  if (!current) {
    return incoming;
  }

  const currentRank = severityRank[current] || 0;
  const incomingRank = severityRank[incoming] || 0;

  return incomingRank > currentRank ? incoming : current;
}

function getSourceVariants(source) {
  if (Array.isArray(source.normalizedVariants) && source.normalizedVariants.length > 0) {
    return source.normalizedVariants
      .filter(variant => variant && variant.text)
      .map(variant => ({
        name: variant.name || 'normalized',
        text: variant.text
      }));
  }

  if (source.normalized) {
    return [
      {
        name: 'normalized',
        text: source.normalized
      }
    ];
  }

  return [];
}

function resetPattern(pattern) {
  if (pattern && typeof pattern.lastIndex === 'number') {
    pattern.lastIndex = 0;
  }
}

function findPatternMatch(variantText, pattern) {
  try {
    resetPattern(pattern);
    const match = variantText.match(pattern);
    resetPattern(pattern);
    return match;
  } catch (error) {
    return null;
  }
}

function getMatchPreview(variantText, source, pattern) {
  const match = findPatternMatch(variantText, pattern);

  if (!match) {
    return preview(source.raw, 180);
  }

  return preview(match[0], 180);
}

function getEvidenceSummary({ rule, source, variant, pattern, matchedPreview }) {
  const variantName = variant.name || 'normalized';
  const location = source.location || 'request';

  if (source.decodedFrom) {
    return `${rule.attackType} evidence matched in ${location} after ${source.decodedFrom} decoding.`;
  }

  if (variantName === 'normalized') {
    return `${rule.attackType} evidence matched in ${location}.`;
  }

  if (variantName === 'sql-comment-joined') {
    return `${rule.attackType} evidence matched in ${location} after SQL comment fragments were joined.`;
  }

  if (variantName === 'path-normalized') {
    return `${rule.attackType} evidence matched in ${location} after path separators were normalized.`;
  }

  if (variantName === 'compact' || variantName === 'compact-sql-comment-joined') {
    return `${rule.attackType} evidence matched in ${location} after spacing and separators were compacted.`;
  }

  return `${rule.attackType} evidence matched in ${location} using ${variantName} normalization.`;
}

function getRuleExplanation(rule, evidence) {
  const locations = Array.from(new Set(evidence.map(item => item.location).filter(Boolean)));
  const variants = Array.from(new Set(evidence.map(item => item.normalizedVariant).filter(Boolean)));

  return {
    ruleId: rule.id,
    attackType: rule.attackType,
    category: rule.category,
    severity: rule.severity,
    baseScore: rule.baseScore,
    description: rule.description,
    evidenceCount: evidence.length,
    matchedLocations: locations,
    matchedVariants: variants,
    summary: `${rule.attackType} matched ${evidence.length} evidence item(s) across ${locations.length || 1} request location(s).`
  };
}

function scanSourceAgainstRule(source, rule) {
  const evidence = [];
  const seen = new Set();
  const variants = getSourceVariants(source);

  for (const variant of variants) {
    for (const pattern of rule.patterns) {
      resetPattern(pattern);

      if (!pattern.test(variant.text)) {
        resetPattern(pattern);
        continue;
      }

      resetPattern(pattern);

      const evidenceKey = `${rule.id}:${source.location}:${variant.name}:${pattern.toString()}`;

      if (seen.has(evidenceKey)) {
        continue;
      }

      seen.add(evidenceKey);

      const matchedPreview = getMatchPreview(variant.text, source, pattern);

      evidence.push({
        ruleId: rule.id,
        location: source.location,
        matchedPattern: pattern.toString(),
        matchedPreview,
        normalizedVariant: variant.name,
        decodedFrom: source.decodedFrom || null,
        evidenceType: 'rule_match',
        summary: getEvidenceSummary({
          rule,
          source,
          variant,
          pattern,
          matchedPreview
        })
      });
    }
  }

  return evidence;
}

function scanRequest(artifacts) {
  const matches = [];

  for (const rule of attackRules) {
    const ruleEvidence = [];

    for (const source of artifacts.sources) {
      const variants = getSourceVariants(source);

      if (variants.length === 0) {
        continue;
      }

      const evidence = scanSourceAgainstRule(source, rule);

      if (evidence.length > 0) {
        ruleEvidence.push(...evidence);
      }
    }

    if (ruleEvidence.length > 0) {
      matches.push({
        id: rule.id,
        attackType: rule.attackType,
        category: rule.category,
        severity: rule.severity,
        baseScore: rule.baseScore,
        description: rule.description,
        evidence: ruleEvidence,
        explanation: getRuleExplanation(rule, ruleEvidence)
      });
    }
  }

  return matches;
}

function summarizeDetections(ruleMatches, behaviorFindings = []) {
  const attackTypes = new Set();
  const categories = new Set();
  const detectionSources = new Set();
  let highestSeverity = null;
  let maxScore = 0;

  ruleMatches.forEach(match => {
    attackTypes.add(match.attackType);
    categories.add(match.category);
    detectionSources.add('rule_engine');
    highestSeverity = getHighestSeverity(highestSeverity, match.severity);
    maxScore = Math.max(maxScore, match.baseScore || 0);
  });

  behaviorFindings.forEach(finding => {
    attackTypes.add(finding.attackType);
    categories.add(finding.category || 'Behavioral Analysis');
    detectionSources.add('behavior_analyzer');
    highestSeverity = getHighestSeverity(highestSeverity, finding.severity);
    maxScore = Math.max(maxScore, finding.score || 0);
  });

  const attackTypeList = Array.from(attackTypes);

  let primaryAttackType = 'Suspicious Request';

  if (attackTypeList.length === 1) {
    primaryAttackType = attackTypeList[0];
  } else if (attackTypeList.length > 1) {
    primaryAttackType = 'Multiple Attack Vectors';
  }

  return {
    attackTypes: attackTypeList,
    categories: Array.from(categories),
    detectionSources: Array.from(detectionSources),
    primaryAttackType,
    highestSeverity: highestSeverity || 'low',
    maxScore,
    matchedRuleCount: ruleMatches.length,
    behaviorFindingCount: behaviorFindings.length,
    summary: attackTypeList.length > 0
      ? `${primaryAttackType} detected by ${ruleMatches.length} rule(s) and ${behaviorFindings.length} behavioral finding(s).`
      : 'No suspicious activity detected.'
  };
}

function flattenEvidence(ruleMatches, behaviorFindings = []) {
  const ruleEvidence = ruleMatches.flatMap(match => {
    return (match.evidence || []).map(item => ({
      source: 'rule_engine',
      attackType: match.attackType,
      category: match.category,
      severity: match.severity,
      description: match.description,
      ruleId: match.id,
      ruleBaseScore: match.baseScore,
      ruleExplanation: match.explanation || null,
      ...item
    }));
  });

  const behaviorEvidence = behaviorFindings.flatMap(finding => {
    const findingEvidence = Array.isArray(finding.evidence)
      ? finding.evidence
      : finding.evidence
        ? [finding.evidence]
        : [];

    if (findingEvidence.length === 0) {
      return [
        {
          source: 'behavior_analyzer',
          findingId: finding.id,
          attackType: finding.attackType,
          category: finding.category || 'Behavioral Analysis',
          severity: finding.severity,
          description: finding.description,
          evidenceType: 'behavior_finding',
          summary: `${finding.attackType} was detected by behavioral analysis.`
        }
      ];
    }

    return findingEvidence.map(item => ({
      source: 'behavior_analyzer',
      findingId: finding.id,
      attackType: finding.attackType,
      category: finding.category || 'Behavioral Analysis',
      severity: finding.severity,
      description: finding.description,
      evidenceType: 'behavior_finding',
      summary: item.summary || `${finding.attackType} behavioral evidence found at ${item.location || 'request'}.`,
      ...item
    }));
  });

  return [...ruleEvidence, ...behaviorEvidence];
}

module.exports = {
  scanRequest,
  summarizeDetections,
  flattenEvidence,
  getHighestSeverity
};