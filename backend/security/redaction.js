'use strict';

const SENSITIVE_KEY_PATTERN = /(?:password|passwd|passphrase|secret|token|api[_-]?key|authorization|cookie|set[_-]?cookie|session(?:[_-]?id)?|csrf|private[_-]?key|access[_-]?key|client[_-]?secret|refresh[_-]?token|jwt|credential|card[_-]?number|credit[_-]?card|cvv|ssn|one[_-]?time[_-]?code|otp|pin)/i;
const REDACTED = '[REDACTED]';

function isSensitiveKey(key) {
  return SENSITIVE_KEY_PATTERN.test(String(key || ''));
}

function redactSensitiveText(value) {
  let text = String(value ?? '');

  // Common authorization and bearer-token formats.
  text = text.replace(/\bBearer\s+[A-Za-z0-9._~+\/-]+=*/gi, `Bearer ${REDACTED}`);
  text = text.replace(/\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, REDACTED);

  // JSON-like and URL/form-style key/value pairs. Do not retain credential values
  // in raw previews or text/XML request bodies.
  const keyAlternation = '(?:password|passwd|passphrase|secret|access[_-]?token|refresh[_-]?token|token|api[_-]?key|authorization|cookie|set[_-]?cookie|session(?:[_-]?id)?|csrf(?:[_-]?token)?|client[_-]?secret|private[_-]?key|access[_-]?key|credential|credit[_-]?card|card[_-]?number|cvv|ssn|one[_-]?time[_-]?code|otp|pin)';
  const quotedPair = new RegExp(`(["']${keyAlternation}["']\\s*:\\s*)["'][^"']*["']`, 'gi');
  const unquotedPair = new RegExp(`(\\b${keyAlternation}\\b\\s*[=:]\\s*)[^&\\s,;}]+`, 'gi');

  text = text.replace(quotedPair, `$1"${REDACTED}"`);
  text = text.replace(unquotedPair, `$1${REDACTED}`);

  // XML elements such as <password>...</password> or <api_key>...</api_key>.
  text = text.replace(
    new RegExp(`(<\\s*${keyAlternation}\\b[^>]*>)[\\s\\S]*?(<\\s*\\/\\s*${keyAlternation}\\s*>)`, 'gi'),
    `$1${REDACTED}$2`
  );

  return text;
}

function redactSensitiveValue(value, key = '') {
  if (isSensitiveKey(key)) {
    return REDACTED;
  }

  if (typeof value === 'string') {
    return redactSensitiveText(value);
  }

  if (Array.isArray(value)) {
    return value.map(item => redactSensitiveValue(item));
  }

  if (value && typeof value === 'object') {
    return Object.fromEntries(
      Object.entries(value).map(([childKey, childValue]) => [
        childKey,
        redactSensitiveValue(childValue, childKey)
      ])
    );
  }

  return value;
}

function redactUrl(value) {
  const raw = String(value || '');

  try {
    const parsed = new URL(raw, 'http://securewatch.invalid');

    for (const [key] of parsed.searchParams.entries()) {
      if (isSensitiveKey(key)) {
        parsed.searchParams.set(key, REDACTED);
      }
    }

    const result = `${parsed.pathname}${parsed.search}${parsed.hash}`;
    return redactSensitiveText(result);
  } catch (error) {
    return redactSensitiveText(raw);
  }
}

function redactEvidence(items = []) {
  if (!Array.isArray(items)) {
    return [];
  }

  return items.map(item => {
    if (!item || typeof item !== 'object') {
      return redactSensitiveValue(item);
    }

    const next = redactSensitiveValue(item);
    const location = String(item.location || '').toLowerCase();

    if (isSensitiveKey(location)) {
      for (const field of ['value', 'matchedPreview', 'summary', 'normalizedVariant', 'raw', 'normalized', 'rawValue', 'normalizedValue', 'matchedValue', 'preview']) {
        if (next[field] !== undefined) {
          next[field] = REDACTED;
        }
      }
    }

    return next;
  });
}


function redactMatchedRules(items = []) {
  if (!Array.isArray(items)) {
    return [];
  }

  return items.map(item => {
    const next = redactSensitiveValue(item || {});
    const locations = Array.isArray(item?.matchedLocations) ? item.matchedLocations : [];
    if (locations.some(isSensitiveKey)) {
      next.matchedVariants = ['[REDACTED]'];
      next.matchedPreviews = ['[REDACTED]'];
      next.explanation = {
        ruleId: item.id || '',
        attackType: item.attackType || '',
        category: item.category || '',
        severity: item.severity || '',
        baseScore: item.baseScore || 0,
        description: item.description || '',
        evidenceCount: item.evidenceCount || 0,
        matchedLocations: locations,
        matchedVariants: ['[REDACTED]'],
        matchedPreviews: ['[REDACTED]'],
        summary: 'A sensitive request field matched this rule; its value was redacted.'
      };
    }
    return next;
  });
}

module.exports = {
  REDACTED,
  isSensitiveKey,
  redactSensitiveText,
  redactSensitiveValue,
  redactUrl,
  redactEvidence,
  redactMatchedRules
};
