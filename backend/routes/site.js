const express = require('express');
const { sanitizeInput } = require('../middleware/inputSanitizer');

const router = express.Router();

router.get('/page', (req, res) => {
  res.json({
    title: 'SecureWatch Protected Site',
    message: 'This is a protected website endpoint for real attack protection testing.'
  });
});

router.post('/comment', (req, res) => {
  const comment = sanitizeInput(req.body.comment || '');

  if (!comment) {
    return res.status(400).json({ error: 'Comment cannot be empty' });
  }

  res.json({
    message: 'Comment accepted',
    comment
  });
});

router.post('/login', (req, res) => {
  const username = sanitizeInput(req.body.username || '');
  const password = sanitizeInput(req.body.password || '');

  if (username === 'admin' && password === 'superSecretPassword123!') {
    return res.json({ success: true, message: 'Login successful' });
  }

  res.status(401).json({ success: false, message: 'Invalid credentials' });
});

router.post('/update-profile', (req, res) => {
  const name = sanitizeInput(req.body.name || '');
  const email = sanitizeInput(req.body.email || '');

  if (!name || !email) {
    return res.status(400).json({ error: 'Name and email are required' });
  }

  res.json({
    message: 'Profile updated',
    profile: {
      name,
      email
    }
  });
});

module.exports = router;
