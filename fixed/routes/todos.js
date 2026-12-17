// Remediated counterpart of ../vulnerable
const express = require('express');
const { requireLogin } = require('./auth');
const { renderMarkdown } = require('../lib/markdown');

const router = express.Router();

const isId = (value) => /^\d+$/.test(value);

router.get('/todos', requireLogin, async (req, res, next) => {
  try {
    const q = String(req.query.q || '');
    const pattern = `%${q.replace(/[\\%_]/g, '\\$&')}%`;
    const todos = await req.app.locals.db.all("SELECT * FROM todos WHERE user_id = ? AND title LIKE ? ESCAPE '\\'", [
      req.session.userId,
      pattern,
    ]);
    res.render('todos', { todos, q });
  } catch (err) {
    next(err);
  }
});

router.post('/todos', requireLogin, async (req, res, next) => {
  try {
    const { title = '', notes = '' } = req.body;
    if (typeof title !== 'string' || typeof notes !== 'string' || !title.trim()) {
      return res.status(400).render('error', { status: 400, message: 'Title is required' });
    }
    await req.app.locals.db.run('INSERT INTO todos (user_id, title, notes) VALUES (?, ?, ?)', [req.session.userId, title, notes]);
    return res.redirect('/todos');
  } catch (err) {
    return next(err);
  }
});

router.get('/todos/:id', requireLogin, async (req, res, next) => {
  try {
    if (!isId(req.params.id)) return next();
    const todo = await req.app.locals.db.get('SELECT * FROM todos WHERE id = ? AND user_id = ?', [req.params.id, req.session.userId]);
    if (!todo) return next();
    return res.render('todo', { todo, notesHtml: renderMarkdown(todo.notes || '') });
  } catch (err) {
    return next(err);
  }
});

router.post('/todos/:id', requireLogin, async (req, res, next) => {
  try {
    if (!isId(req.params.id)) return next();
    const { title = '', notes = '', done } = req.body;
    if (typeof title !== 'string' || typeof notes !== 'string' || !title.trim()) {
      return res.status(400).render('error', { status: 400, message: 'Title is required' });
    }
    await req.app.locals.db.run('UPDATE todos SET title = ?, notes = ?, done = ? WHERE id = ? AND user_id = ?', [title, notes, done ? 1 : 0, req.params.id, req.session.userId]);
    return res.redirect(`/todos/${req.params.id}`);
  } catch (err) {
    return next(err);
  }
});

router.post('/todos/:id/delete', requireLogin, async (req, res, next) => {
  try {
    if (!isId(req.params.id)) return next();
    await req.app.locals.db.run('DELETE FROM todos WHERE id = ? AND user_id = ?', [req.params.id, req.session.userId]);
    return res.redirect('/todos');
  } catch (err) {
    return next(err);
  }
});

module.exports = { router };
