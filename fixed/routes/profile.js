// Remediated counterpart of ../vulnerable
const express = require('express');
const { requireLogin } = require('./auth');

const router = express.Router();
const DEFAULTS = { displayName: '', bio: '', theme: 'light' };
const MAX_LENGTH = 200;

async function loadSettings(db, userId) {
  const user = await db.get('SELECT settings FROM users WHERE id = ?', [userId]);
  return user && user.settings ? JSON.parse(user.settings) : {};
}

// Copies only known string fields, so unexpected keys such as constructor or __proto__ are ignored.
function pickSettings(body) {
  const picked = {};
  for (const key of Object.keys(DEFAULTS)) {
    if (typeof body[key] === 'string') picked[key] = body[key].slice(0, MAX_LENGTH);
  }
  return picked;
}

router.get('/profile', requireLogin, async (req, res, next) => {
  try {
    const stored = await loadSettings(req.app.locals.db, req.session.userId);
    res.render('profile', { settings: { ...DEFAULTS, ...stored } });
  } catch (err) {
    next(err);
  }
});

router.post('/profile', requireLogin, async (req, res, next) => {
  try {
    const db = req.app.locals.db;
    const stored = await loadSettings(db, req.session.userId);
    const settings = { ...DEFAULTS, ...stored, ...pickSettings(req.body || {}) };
    await db.run('UPDATE users SET settings = ?, display_name = ?, bio = ? WHERE id = ?', [
      JSON.stringify(settings),
      settings.displayName,
      settings.bio,
      req.session.userId,
    ]);
    res.json({ settings });
  } catch (err) {
    next(err);
  }
});

module.exports = { router };
