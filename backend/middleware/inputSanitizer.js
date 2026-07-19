// Context-aware output encoding.
// These do NOT mutate input for storage; they encode for safe display.

const htmlEntities = {
  '&': '&amp;',
  '<': '&lt;',
  '>': '&gt;',
  '"': '&quot;',
  "'": '&#x27;',
  '/': '&#x2F;'
};

const escapeHtml = (value) => {
  if (typeof value !== 'string') return value;
  return value.replace(/[&<>"'/]/g, char => htmlEntities[char]);
};

// Backward-compatible wrapper: escapes HTML instead of stripping content.
// This keeps the API surface the same for site.js and test.js,
// but no longer destroys words like "selection" or "password--reset".
const sanitizeInput = (input) => {
  if (typeof input === 'string') {
    return escapeHtml(input).trim();
  }

  if (Array.isArray(input)) {
    return input.map(sanitizeInput);
  }

  if (input && typeof input === 'object') {
    return Object.fromEntries(
      Object.entries(input).map(([key, value]) => [key, sanitizeInput(value)])
    );
  }

  return input;
};

module.exports = {
  sanitizeInput,
  escapeHtml
};