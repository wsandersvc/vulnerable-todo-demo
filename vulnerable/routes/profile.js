// Intentionally vulnerable demo - do not deploy
const express = require('express');
const _ = require('lodash');
const { requireLogin } = require('./auth');

const router = express.Router();
const DEFAULTS = { displayName: '', bio: '', theme: 'light' };

async function loadSettings(db, userId) {
  const user = await db.get('SELECT settings FROM users WHERE id = ?', [userId]);
  return user && user.settings ? JSON.parse(user.settings) : {};
}

router.get('/profile', requireLogin, async (req, res, next) => {
  try {
    const stored = await loadSettings(req.app.locals.db, req.session.userId);
    res.render('profile', { settings: _.merge({}, DEFAULTS, stored) });
  } catch (err) {
    next(err);
  }
});

router.post('/profile', requireLogin, async (req, res, next) => {
  try {
    const db = req.app.locals.db;
    const stored = await loadSettings(db, req.session.userId);
    const settings = _.merge({}, DEFAULTS, stored);
    _.merge(settings, req.body);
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
