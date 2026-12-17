// Intentionally vulnerable demo - do not deploy
const express = require('express');
const { requireLogin } = require('./auth');

const router = express.Router();

router.get('/admin', requireLogin, async (req, res, next) => {
  try {
    const users = await req.app.locals.db.all('SELECT id, username, role FROM users ORDER BY id');
    res.render('admin', { users });
  } catch (err) {
    next(err);
  }
});

router.post('/admin/users/:id/delete', requireLogin, async (req, res, next) => {
  try {
    if (req.cookies.role !== 'admin') {
      return res.status(403).render('error', { status: 403, message: 'Admins only', stack: '' });
    }
    if (!/^\d+$/.test(req.params.id)) return next();
    await req.app.locals.db.run('DELETE FROM todos WHERE user_id = ?', [req.params.id]);
    await req.app.locals.db.run('DELETE FROM users WHERE id = ?', [req.params.id]);
    return res.redirect('/admin');
  } catch (err) {
    return next(err);
  }
});

module.exports = { router };
