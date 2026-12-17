// Intentionally vulnerable demo - do not deploy
const express = require('express');
const { hashPassword } = require('../db');

const router = express.Router();

function requireLogin(req, res, next) {
  if (!req.session.userId) return res.redirect('/login');
  return next();
}

router.get('/register', (req, res) => res.render('register', { error: null }));

router.post('/register', async (req, res, next) => {
  try {
    const { username = '', password = '' } = req.body;
    if (!username || !password) return res.status(400).render('register', { error: 'Username and password are required' });
    try {
      await req.app.locals.db.run('INSERT INTO users (username, password) VALUES (?, ?)', [username, hashPassword(password)]);
    } catch (err) {
      if (err.code === 'SQLITE_CONSTRAINT') return res.status(409).render('register', { error: 'Username already taken' });
      throw err;
    }
    return res.redirect('/login');
  } catch (err) {
    return next(err);
  }
});

router.get('/login', (req, res) => res.render('login', { error: null, next: req.query.next || '' }));

router.post('/login', async (req, res, next) => {
  try {
    const { username = '', password = '' } = req.body;
    const sql = `SELECT * FROM users WHERE username = '${username}' AND password = '${hashPassword(password)}'`;
    const user = await req.app.locals.db.get(sql);
    if (!user) return res.status(401).render('login', { error: 'Invalid username or password', next: '' });
    req.session.userId = user.id;
    res.cookie('role', user.role);
    return res.redirect(req.query.next || req.body.next || '/todos');
  } catch (err) {
    return next(err);
  }
});

router.post('/logout', (req, res) => {
  res.clearCookie('sid');
  res.redirect('/login');
});

module.exports = { router, requireLogin };
