function safeToString(value) {
  if (value === undefined || value === null) {
    return '';
  }

  if (Buffer.isBuffer(value)) {
    return value.toString('utf8');
  }

  if (typeof value === 'string') {
    return value;
  }

  if (typeof value === 'number' || typeof value === 'boolean') {
    return String(value);
  }

  try {
    return JSON.stringify(value);
  } catch (error) {
    return '[unserializable]';
  }
}

function decodeHtmlEntities(text) {
  return text
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&apos;/gi, "'")
    .replace(/&nbsp;/gi, ' ')
    .replace(/&Tab;/gi, ' ')
    .replace(/&NewLine;/gi, ' ')
    .replace(/&colon;/gi, ':')
    .replace(/&sol;/gi, '/')
    .replace(/&#x27;/gi, "'")
    .replace(/&#39;/gi, "'")
    .replace(/&#x2f;/gi, '/')
    .replace(/&#x5c;/gi, '\\')
    .replace(/&#92;/gi, '\\')
    .replace(/&#(\d+);/g, (match, decimal) => {
      const code = Number(decimal);

      if (!Number.isFinite(code) || code < 0 || code > 0x10ffff) {
        return match;
      }

      try {
        return String.fromCodePoint(code);
      } catch (error) {
        return match;
      }
    })
    .replace(/&#x([0-9a-fA-F]+);/g, (match, hex) => {
      const code = parseInt(hex, 16);

      if (!Number.isFinite(code) || code < 0 || code > 0x10ffff) {
        return match;
      }

      try {
        return String.fromCodePoint(code);
      } catch (error) {
        return match;
      }
    });
}

function decodeUnicodeEscapes(text) {
  return text
    .replace(/%u([0-9a-fA-F]{4})/g, (match, hex) => {
      const code = parseInt(hex, 16);
      return Number.isFinite(code) ? String.fromCharCode(code) : match;
    })
    .replace(/\\u\{([0-9a-fA-F]{1,6})\}/g, (match, hex) => {
      const code = parseInt(hex, 16);

      if (!Number.isFinite(code) || code < 0 || code > 0x10ffff) {
        return match;
      }

      try {
        return String.fromCodePoint(code);
      } catch (error) {
        return match;
      }
    })
    .replace(/\\u([0-9a-fA-F]{4})/g, (match, hex) => {
      const code = parseInt(hex, 16);
      return Number.isFinite(code) ? String.fromCharCode(code) : match;
    })
    .replace(/\\x([0-9a-fA-F]{2})/g, (match, hex) => {
      const code = parseInt(hex, 16);
      return Number.isFinite(code) ? String.fromCharCode(code) : match;
    });
}

function decodeCssEscapes(text) {
  return text.replace(/\\([0-9a-fA-F]{1,6})\s?/g, (match, hex) => {
    const code = parseInt(hex, 16);

    if (!Number.isFinite(code) || code < 0 || code > 0x10ffff) {
      return match;
    }

    try {
      return String.fromCodePoint(code);
    } catch (error) {
      return match;
    }
  });
}

function tryUrlDecode(text) {
  const repaired = text.replace(/%(?![0-9a-fA-F]{2})/g, '%25');

  try {
    return decodeURIComponent(repaired);
  } catch (error) {
    return text.replace(/%([0-9a-fA-F]{2})/g, (match, hex) => {
      const code = parseInt(hex, 16);
      return Number.isFinite(code) ? String.fromCharCode(code) : match;
    });
  }
}

function normalizeUnicode(text) {
  try {
    return text.normalize('NFKC');
  } catch (error) {
    return text;
  }
}

function normalizeSeparators(text) {
  return text
    .replace(/[\u2215\u2044]/g, '/')
    .replace(/[\uFF3C]/g, '\\')
    .replace(/[\uFF0F]/g, '/')
    .replace(/[\uFF1C]/g, '<')
    .replace(/[\uFF1E]/g, '>')
    .replace(/[\uFF02]/g, '"')
    .replace(/[\uFF07]/g, "'");
}

function removeInvisibleCharacters(text) {
  return text
    .replace(/[\u200B-\u200D\uFEFF]/g, '')
    .replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, '');
}

function stripSqlComments(text, joinFragments = false) {
  const replacement = joinFragments ? '' : ' ';

  return text
    .replace(/\/\*!?\d*[\s\S]*?\*\//g, replacement)
    .replace(/\/\*[\s\S]*?\*\//g, replacement)
    .replace(/--[^\r\n]*/g, ' ')
    .replace(/#[^\r\n]*/g, ' ');
}

function collapseWhitespace(text) {
  return text.replace(/\s+/g, ' ').trim();
}

function deepNormalize(value) {
  let text = safeToString(value);

  for (let pass = 0; pass < 8; pass += 1) {
    const before = text;

    text = text.replace(/\+/g, ' ');
    text = tryUrlDecode(text);
    text = decodeHtmlEntities(text);
    text = decodeUnicodeEscapes(text);
    text = decodeCssEscapes(text);
    text = normalizeUnicode(text);
    text = normalizeSeparators(text);
    text = removeInvisibleCharacters(text);

    if (text === before) {
      break;
    }
  }

  return collapseWhitespace(
    stripSqlComments(text, false)
      .replace(/<!--[\s\S]*?-->/g, ' ')
      .replace(/\0/g, '')
  ).toLowerCase();
}

function normalizePathShape(text) {
  return collapseWhitespace(
    text
      .replace(/\\/g, '/')
      .replace(/\/{2,}/g, '/')
      .replace(/\0/g, '')
  ).toLowerCase();
}

function compactText(text) {
  return text
    .replace(/\s+/g, '')
    .replace(/["'`]+/g, '')
    .toLowerCase();
}

function buildNormalizedVariants(value) {
  const raw = safeToString(value);
  const variants = new Map();

  const addVariant = (name, text) => {
    const normalized = safeToString(text);

    if (normalized) {
      variants.set(name, normalized);
    }
  };

  const base = deepNormalize(raw);
  const joinedSqlComments = deepNormalize(stripSqlComments(raw, true));
  const pathNormalized = normalizePathShape(base);
  const compact = compactText(base);
  const compactJoined = compactText(joinedSqlComments);

  addVariant('normalized', base);
  addVariant('sql-comment-joined', joinedSqlComments);
  addVariant('path-normalized', pathNormalized);
  addVariant('compact', compact);
  addVariant('compact-sql-comment-joined', compactJoined);

  return Array.from(variants.entries()).map(([name, text]) => ({
    name,
    text
  }));
}

function tryBase64Decode(value) {
  if (typeof value !== 'string') {
    return '';
  }

  const text = value.trim();

  if (text.length < 8 || text.length > 5000) {
    return '';
  }

  if (text.length % 4 !== 0) {
    return '';
  }

  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(text)) {
    return '';
  }

  try {
    const decoded = Buffer.from(text, 'base64').toString('utf8');

    if (/^[\x09\x0A\x0D\x20-\x7E]+$/.test(decoded)) {
      return decoded;
    }
  } catch (error) {
    return '';
  }

  return '';
}

function createSource(location, raw, decodedFrom = null) {
  const normalizedVariants = buildNormalizedVariants(raw);
  const normalized = normalizedVariants.find(item => item.name === 'normalized')?.text || '';

  return {
    location,
    raw,
    normalized,
    normalizedVariants,
    decodedFrom
  };
}

function extractStrings(value, location = 'value', output = [], depth = 0) {
  if (depth > 8) {
    return output;
  }

  if (value === undefined || value === null) {
    return output;
  }

  if (typeof value === 'string') {
    output.push(createSource(location, value));

    const decodedBase64 = tryBase64Decode(value);

    if (decodedBase64) {
      output.push(createSource(`${location}:base64`, decodedBase64, 'base64'));
    }

    return output;
  }

  if (typeof value === 'number' || typeof value === 'boolean') {
    output.push(createSource(location, String(value)));
    return output;
  }

  if (Array.isArray(value)) {
    value.forEach((item, index) => {
      extractStrings(item, `${location}[${index}]`, output, depth + 1);
    });

    return output;
  }

  if (typeof value === 'object') {
    Object.entries(value).forEach(([key, nestedValue]) => {
      output.push(createSource(`${location}.${key}:key`, key));
      extractStrings(nestedValue, `${location}.${key}`, output, depth + 1);
    });
  }

  return output;
}

function getBodyString(req) {
  if (!req.body) {
    return '';
  }

  if (typeof req.body === 'string') {
    return req.body;
  }

  if (Buffer.isBuffer(req.body)) {
    return req.body.toString('utf8');
  }

  return safeToString(req.body);
}

function getQueryString(req) {
  return Object.entries(req.query || {})
    .map(([key, value]) => {
      if (Array.isArray(value)) {
        return `${key}=${value.join(',')}`;
      }

      return `${key}=${value}`;
    })
    .join('&');
}

function getSafeHeaders(req) {
  return {
    'user-agent': req.get('user-agent') || '',
    'content-type': req.get('content-type') || '',
    accept: req.get('accept') || '',
    'accept-language': req.get('accept-language') || '',
    origin: req.get('origin') || '',
    referer: req.get('referer') || req.get('referrer') || '',
    host: req.get('host') || ''
  };
}

function preview(value, maxLength = 500) {
  const text = safeToString(value);

  if (text.length <= maxLength) {
    return text;
  }

  return `${text.slice(0, maxLength)}...`;
}

function buildRequestArtifacts(req) {
  const url = req.originalUrl || req.url || '';
  const path = req.path || '';
  const method = req.method || 'GET';
  const bodyString = getBodyString(req);
  const queryString = getQueryString(req);
  const safeHeaders = getSafeHeaders(req);
  const headersString = safeToString(safeHeaders);

  const sources = [
    createSource('url', url),
    createSource('path', path),
    createSource('query', queryString),
    createSource('body', bodyString),
    createSource('headers', headersString),
    ...extractStrings(req.query || {}, 'query'),
    ...extractStrings(req.body || {}, 'body')
  ].filter(item => item.raw !== undefined && item.raw !== null);

  const normalizedCombinedText = sources
    .map(source => source.normalized)
    .filter(Boolean)
    .join(' ');

  const rawCombinedText = sources
    .map(source => safeToString(source.raw))
    .filter(Boolean)
    .join(' ');

  return {
    method,
    path,
    url,
    bodyString,
    queryString,
    headersString,
    safeHeaders,
    sources,
    normalizedCombinedText,
    rawCombinedText,
    rawPreview: preview(rawCombinedText),
    normalizedPreview: preview(normalizedCombinedText),
    lengths: {
      url: url.length,
      path: path.length,
      body: bodyString.length,
      query: queryString.length,
      headers: headersString.length,
      combined: rawCombinedText.length
    }
  };
}

module.exports = {
  safeToString,
  deepNormalize,
  buildNormalizedVariants,
  tryBase64Decode,
  extractStrings,
  getBodyString,
  getQueryString,
  getSafeHeaders,
  preview,
  buildRequestArtifacts
};