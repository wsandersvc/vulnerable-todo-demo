// Intentionally vulnerable demo - do not deploy
const express = require('express');
const marked = require('marked');
const { requireLogin } = require('./auth');

const router = express.Router();

const isId = (value) => /^\d+$/.test(value);

router.get('/todos', requireLogin, async (req, res, next) => {
  try {
    const q = req.query.q || '';
    const sql = `SELECT * FROM todos WHERE user_id = ${req.session.userId} AND title LIKE '%${q}%'`;
    const todos = await req.app.locals.db.all(sql);
    res.render('todos', { todos, q });
  } catch (err) {
    next(err);
  }
});

router.post('/todos', requireLogin, async (req, res, next) => {
  try {
    const { title = '', notes = '' } = req.body;
    if (typeof title !== 'string' || typeof notes !== 'string' || !title.trim()) {
      return res.status(400).render('error', { status: 400, message: 'Title is required', stack: '' });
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
    const todo = await req.app.locals.db.get('SELECT * FROM todos WHERE id = ?', [req.params.id]);
    if (!todo) return next();
    return res.render('todo', { todo, notesHtml: marked(todo.notes || '') });
  } catch (err) {
    return next(err);
  }
});

router.post('/todos/:id', requireLogin, async (req, res, next) => {
  try {
    if (!isId(req.params.id)) return next();
    const { title = '', notes = '', done } = req.body;
    if (typeof title !== 'string' || typeof notes !== 'string' || !title.trim()) {
      return res.status(400).render('error', { status: 400, message: 'Title is required', stack: '' });
    }
    await req.app.locals.db.run('UPDATE todos SET title = ?, notes = ?, done = ? WHERE id = ?', [title, notes, done ? 1 : 0, req.params.id]);
    return res.redirect(`/todos/${req.params.id}`);
  } catch (err) {
    return next(err);
  }
});

router.post('/todos/:id/delete', requireLogin, async (req, res, next) => {
  try {
    if (!isId(req.params.id)) return next();
    await req.app.locals.db.run('DELETE FROM todos WHERE id = ?', [req.params.id]);
    return res.redirect('/todos');
  } catch (err) {
    return next(err);
  }
});

module.exports = { router };
