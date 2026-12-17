// Intentionally vulnerable demo - do not deploy
const fs = require('fs');
const os = require('os');
const path = require('path');
const { exec } = require('child_process');
const express = require('express');
const multer = require('multer');
const { requireLogin } = require('./auth');

const router = express.Router();

const upload = multer({
  storage: multer.diskStorage({
    destination: (req, file, cb) => cb(null, path.join(req.app.locals.dataDir, 'files')),
    filename: (req, file, cb) => cb(null, file.originalname),
  }),
});

router.get('/todos/export', requireLogin, async (req, res, next) => {
  try {
    const todos = await req.app.locals.db.all('SELECT id, title, done FROM todos WHERE user_id = ?', [req.session.userId]);
    const csv = ['id,title,done', ...todos.map((t) => `${t.id},"${String(t.title).replace(/"/g, '""')}",${t.done}`)].join('\n');
    const csvPath = path.join(os.tmpdir(), `export-${req.session.userId}-${Date.now()}.csv`);
    fs.writeFileSync(csvPath, csv);
    const filesDir = path.join(req.app.locals.dataDir, 'files');
    const name = req.query.name || 'export';
    exec(`gzip -c "${csvPath}" > "${filesDir}"/${name}.csv.gz`, (err) => {
      fs.unlink(csvPath, () => {});
      if (err) return next(err);
      return res.type('text/plain').send(`exported:${name}.csv.gz`);
    });
  } catch (err) {
    next(err);
  }
});

router.post('/todos/:id/attachment', requireLogin, upload.single('file'), async (req, res, next) => {
  try {
    if (!/^\d+$/.test(req.params.id) || !req.file) return next();
    await req.app.locals.db.run('UPDATE todos SET attachment = ? WHERE id = ?', [req.file.filename, req.params.id]);
    return res.redirect(`/todos/${req.params.id}`);
  } catch (err) {
    return next(err);
  }
});

router.get('/files/download', requireLogin, (req, res, next) => {
  const filesDir = path.join(req.app.locals.dataDir, 'files');
  res.sendFile(path.join(filesDir, String(req.query.name || '')), (err) => {
    if (err) next(err.code === 'ENOENT' ? undefined : err);
  });
});

module.exports = { router };
