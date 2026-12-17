// Remediated counterpart of ../vulnerable
const crypto = require('crypto');
const express = require('express');
const { hashPassword, verifyPassword } = require('../db');
const { failedLoginLimiter } = require('../lib/rateLimit');

const router = express.Router();

// Hash compared against when the username does not exist, so unknown and known users take equally long.
const DUMMY_HASH = hashPassword(crypto.randomBytes(16).toString('hex'));

// The session must belong to a user that still exists; deleted users are logged out on their next request.
async function currentUser(req) {
  if (!req.session.userId) return null;
  const user = await req.app.locals.db.get('SELECT id, role FROM users WHERE id = ?', [req.session.userId]);
  return user || null;
}

function endSession(req, res) {
  req.session.destroy(() => {
    res.clearCookie('sid');
    res.redirect('/login');
  });
}

async function requireLogin(req, res, next) {
  try {
    if (!req.session.userId) return res.redirect('/login');
    const user = await currentUser(req);
    if (!user) return endSession(req, res);
    return next();
  } catch (err) {
    return next(err);
  }
}

// Only same-site absolute paths are accepted as post-login destinations.
function safeNext(value) {
  return typeof value === 'string' && /^\/(?![/\\])/.test(value) ? value : '/todos';
}

router.get('/register', (req, res) => res.render('register', { error: null }));

router.post('/register', async (req, res, next) => {
  try {
    const { username = '', password = '' } = req.body;
    if (!username || !password) return res.status(400).render('register', { error: 'Username and password are required' });
    try {
      await req.app.locals.db.run('INSERT INTO users (username, password) VALUES (?, ?)', [username, await hashPassword(password)]);
    } catch (err) {
      if (err.code === 'SQLITE_CONSTRAINT') return res.status(409).render('register', { error: 'Username already taken' });
      throw err;
    }
    return res.redirect('/login');
  } catch (err) {
    return next(err);
  }
});

router.get('/login', (req, res) => res.render('login', { error: null, next: safeNext(req.query.next) }));

router.post('/login', failedLoginLimiter({ max: 5, windowMs: 60000 }), async (req, res, next) => {
  try {
    const { username = '', password = '' } = req.body;
    const user = await req.app.locals.db.get('SELECT * FROM users WHERE username = ?', [String(username)]);
    const passwordMatches = await verifyPassword(password, user ? user.password : await DUMMY_HASH);
    if (!user || !passwordMatches) {
      return res.status(401).render('login', { error: 'Invalid username or password', next: '' });
    }
    const destination = safeNext(req.query.next || req.body.next);
    return req.session.regenerate((err) => {
      if (err) return next(err);
      req.session.userId = user.id;
      return res.redirect(destination);
    });
  } catch (err) {
    return next(err);
  }
});

router.post('/logout', (req, res, next) => {
  req.session.destroy((err) => {
    if (err) return next(err);
    res.clearCookie('sid');
    return res.redirect('/login');
  });
});

// Authorizes against the role stored in the database for the logged-in user, never a client value.
function requireRole(role) {
  return async (req, res, next) => {
    try {
      if (!req.session.userId) return res.redirect('/login');
      const user = await currentUser(req);
      if (!user) return endSession(req, res);
      if (user.role !== role) return res.status(403).render('error', { status: 403, message: 'Forbidden' });
      return next();
    } catch (err) {
      return next(err);
    }
  };
}

module.exports = { router, requireLogin, requireRole };
