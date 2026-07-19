const express = require('express');
const router = express.Router();
const { sanitizeInput } = require('../middleware/inputSanitizer');

// Controlled validation endpoint for SQL injection detection.
router.get('/sql', (req, res) => {
  const id = sanitizeInput(req.query.id || '');
  // This intentionally mirrors unsafe input handling so detection rules can inspect it.
  res.json({ 
    message: 'SQL query executed',
    query: `SELECT * FROM users WHERE id = ${id}`
  });
});

// Controlled validation endpoint for XSS detection.
router.post('/comment', (req, res) => {
  const comment = sanitizeInput(req.body.comment || '');
  res.json({ 
    message: 'Comment posted',
    comment
  });
});

// Controlled validation endpoint for path traversal detection.
router.get('/file', (req, res) => {
  const file = sanitizeInput(req.query.file || '');
  res.json({ 
    message: 'File accessed',
    path: file
  });
});

// Controlled validation endpoint for command injection detection.
router.post('/execute', (req, res) => {
  const command = sanitizeInput(req.body.command || '');
  res.json({ 
    message: 'Command executed',
    command
  });
});

// Controlled validation endpoint for brute-force detection.
router.post('/login', (req, res) => {
  const username = sanitizeInput(req.body.username || '');
  const password = sanitizeInput(req.body.password || '');
  
  // Controlled login failure used by brute-force validation.
  if (username === 'admin' && password === 'superSecretPassword123!') {
    res.json({ success: true, message: 'Login successful' });
  } else {
    res.status(401).json({ success: false, message: 'Invalid credentials' });
  }
});

// Controlled validation endpoint for CSRF handling.
router.post('/delete', (req, res) => {
  const id = sanitizeInput(req.body.id || '');
  res.json({ 
    message: 'Resource deleted',
    id
  });
});

// Controlled validation endpoint for file-upload inspection.
router.post('/upload', (req, res) => {
  const filename = sanitizeInput(req.body.filename || '');
  const content = sanitizeInput(req.body.content || '');
  res.json({ 
    message: 'File uploaded',
    filename
  });
});

// Controlled validation endpoint for XXE detection.
router.post('/xml', express.text({ type: 'application/xml' }), (req, res) => {
  const xmlPayload = typeof req.body === 'string' ? req.body : '';
  res.json({
    message: 'XML payload received',
    xml: xmlPayload
  });
});

// Controlled validation endpoint for LDAP injection detection.
router.get('/ldap', (req, res) => {
  const username = sanitizeInput(req.query.username || '');
  res.json({
    message: 'LDAP filter executed',
    filter: `(uid=${username})`
  });
});

// Controlled validation endpoint for SSTI detection.
router.post('/template', (req, res) => {
  const template = sanitizeInput(req.body.template || '');
  res.json({
    message: 'Template rendered',
    rendered: template
  });
});

// Controlled validation endpoint for NoSQL injection detection.
router.post('/nosql', (req, res) => {
  const query = sanitizeInput(req.body.query || '');
  res.json({
    message: 'NoSQL query executed',
    query
  });
});

// Health-style endpoint for validating that test routes are reachable.
router.get('/ping', (req, res) => {
  res.json({ message: 'pong', timestamp: new Date() });
});

module.exports = router;