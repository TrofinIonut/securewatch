'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { buildRequestArtifacts } = require('../backend/security/normalizer');
const { scanRequest } = require('../backend/security/ruleEngine');

function scanFixture({ method = 'POST', path = '/test', query = {}, body = {}, headers = {} }) {
  const normalizedHeaders = Object.fromEntries(
    Object.entries(headers).map(([key, value]) => [key.toLowerCase(), value])
  );
  const request = {
    method,
    path,
    originalUrl: path,
    query,
    body,
    params: {},
    headers: normalizedHeaders,
    get(name) {
      return normalizedHeaders[String(name).toLowerCase()] || '';
    }
  };

  return scanRequest(buildRequestArtifacts(request));
}

const attackFixtures = [
  {
    name: 'SQL injection',
    expected: 'SQL Injection',
    request: { method: 'GET', path: '/search', query: { id: '1 OR 1=1' } }
  },
  {
    name: 'cross-site scripting',
    expected: 'XSS',
    request: { path: '/comments', body: { comment: '<script>alert(1)</script>' } }
  },
  {
    name: 'path traversal',
    expected: 'Path Traversal',
    request: { method: 'GET', path: '/download', query: { file: '../../etc/passwd' } }
  },
  {
    name: 'command injection',
    expected: 'Command Injection',
    request: { path: '/tools', body: { command: '127.0.0.1 && whoami' } }
  },
  {
    name: 'NoSQL injection',
    expected: 'NoSQL Injection',
    request: { path: '/users', body: { username: { $ne: null } } }
  },
  {
    name: 'server-side template injection',
    expected: 'SSTI',
    request: { path: '/render', body: { template: '{{7*7}}' } }
  },
  {
    name: 'XML external entity injection',
    expected: 'XXE',
    request: {
      path: '/xml',
      body: { xml: '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>' }
    }
  },
  {
    name: 'LDAP injection',
    expected: 'LDAP Injection',
    request: { method: 'GET', path: '/directory', query: { filter: '*)(uid=*)' } }
  }
];

for (const fixture of attackFixtures) {
  test(`rule engine detects ${fixture.name}`, () => {
    const matches = scanFixture(fixture.request);
    assert.ok(
      matches.some(match => match.attackType === fixture.expected),
      `Expected ${fixture.expected}; got ${matches.map(match => match.attackType).join(', ') || 'no findings'}`
    );
  });
}

test('normalization detects encoded, case-varied and comment-obfuscated probes', () => {
  const probes = [
    {
      expected: 'SQL Injection',
      request: { method: 'GET', path: '/search', query: { id: '1/**/OR/**/1=1' } }
    },
    {
      expected: 'Path Traversal',
      request: { method: 'GET', path: '/download', query: { file: '%252e%252e%252f%252e%252e%252fetc%252fpasswd' } }
    },
    {
      expected: 'XSS',
      request: { path: '/comment', body: { comment: '<ScRiPt>alert(1)</ScRiPt>' } }
    },
    {
      expected: 'XSS',
      request: { method: 'GET', path: '/search', query: { q: '%3Cscript%3Ealert(1)%3C/script%3E' } }
    }
  ];

  for (const probe of probes) {
    const matches = scanFixture(probe.request);
    assert.ok(matches.some(match => match.attackType === probe.expected), `Expected obfuscated ${probe.expected} detection.`);
  }
});

test('ordinary application text does not trigger injection rules', () => {
  const benignMessages = [
    'Please select a date from the calendar.',
    'The website uses JavaScript to display weather information.',
    'Read the file from the downloads folder.',
    'The command option can be configured from the settings page.',
    'Our NoSQL database stores customer preferences.',
    'The template was updated yesterday.',
    'The XML document references an external documentation page.',
    'Search for users with the uid attribute.',
    'This is a normal support request about account settings.',
    'My password reset email has not arrived.'
  ];

  for (const message of benignMessages) {
    const matches = scanFixture({
      path: '/support',
      body: { message }
    });
    assert.equal(matches.length, 0, `Unexpected detection for benign message: ${message}`);
  }
});
