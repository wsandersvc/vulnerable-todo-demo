// Remediated counterpart of ../vulnerable
const express = require('express');
const jwt = require('jsonwebtoken');
const config = require('../config');
const { requireLogin } = require('./auth');

const router = express.Router();

router.post('/todos/:id/share', requireLogin, async (req, res, next) => {
  try {
    if (!/^\d+$/.test(req.params.id)) return next();
    const todo = await req.app.locals.db.get('SELECT id FROM todos WHERE id = ? AND user_id = ?', [req.params.id, req.session.userId]);
    if (!todo) return next();
    const token = jwt.sign({ todoId: todo.id }, config.jwtSecret, { algorithm: 'HS256', expiresIn: '1d' });
    return res.type('text/plain').send(`/shared/${token}`);
  } catch (err) {
    return next(err);
  }
});

router.get('/shared/:token', async (req, res, next) => {
  try {
    let payload;
    try {
      payload = jwt.verify(req.params.token, config.jwtSecret, { algorithms: ['HS256'] });
    } catch (err) {
      return res.status(400).render('error', { status: 400, message: 'Invalid share link' });
    }
    const todo = await req.app.locals.db.get('SELECT * FROM todos WHERE id = ?', [payload.todoId]);
    if (!todo) return next();
    return res.render('shared', { todo });
  } catch (err) {
    return next(err);
  }
});

module.exports = { router };
