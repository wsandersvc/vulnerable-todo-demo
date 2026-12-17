// Remediated counterpart of ../vulnerable
const express = require('express');
const { requireRole } = require('./auth');

const router = express.Router();

router.get('/admin', requireRole('admin'), async (req, res, next) => {
  try {
    const users = await req.app.locals.db.all('SELECT id, username, role FROM users ORDER BY id');
    res.render('admin', { users });
  } catch (err) {
    next(err);
  }
});

router.post('/admin/users/:id/delete', requireRole('admin'), async (req, res, next) => {
  try {
    if (!/^\d+$/.test(req.params.id)) return next();
    if (Number(req.params.id) === req.session.userId) {
      return res.status(400).render('error', { status: 400, message: 'You cannot delete your own account' });
    }
    await req.app.locals.db.run('DELETE FROM todos WHERE user_id = ?', [req.params.id]);
    await req.app.locals.db.run('DELETE FROM users WHERE id = ?', [req.params.id]);
    return res.redirect('/admin');
  } catch (err) {
    return next(err);
  }
});

module.exports = { router };
