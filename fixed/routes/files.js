// Remediated counterpart of ../vulnerable
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const zlib = require('zlib');
const express = require('express');
const multer = require('multer');
const { requireLogin } = require('./auth');
const { verifyCsrf } = require('../lib/csrf');

const router = express.Router();
const SAFE_NAME = /^[A-Za-z0-9_-]{1,64}$/;
const SAFE_EXT = /^\.[A-Za-z0-9]{1,8}$/;

// Quotes a CSV cell and defuses spreadsheet formulas (values starting with = + - @ tab or CR).
function csvCell(value) {
  const text = String(value);
  const safe = /^[=+\-@\t\r]/.test(text) ? `'${text}` : text;
  return `"${safe.replace(/"/g, '""')}"`;
}

const upload = multer({
  limits: { fileSize: 1024 * 1024 },
  storage: multer.diskStorage({
    destination: (req, file, cb) => cb(null, path.join(req.app.locals.dataDir, 'files')),
    filename: (req, file, cb) => {
      const ext = path.extname(file.originalname);
      cb(null, crypto.randomUUID() + (SAFE_EXT.test(ext) ? ext : ''));
    },
  }),
});

router.get('/todos/export', requireLogin, async (req, res, next) => {
  try {
    const name = req.query.name === undefined ? 'export' : String(req.query.name);
    if (!SAFE_NAME.test(name)) return res.status(400).render('error', { status: 400, message: 'Invalid export name' });
    const todos = await req.app.locals.db.all('SELECT id, title, done FROM todos WHERE user_id = ?', [req.session.userId]);
    const csv = ['id,title,done', ...todos.map((t) => `${t.id},${csvCell(t.title)},${t.done}`)].join('\n');
    const filesDir = path.join(req.app.locals.dataDir, 'files');
    const fileName = `export-${req.session.userId}-${name}.csv.gz`;
    fs.writeFileSync(path.join(filesDir, fileName), zlib.gzipSync(csv));
    return res.type('text/plain').send(`exported:${fileName}`);
  } catch (err) {
    return next(err);
  }
});

router.post('/todos/:id/attachment', requireLogin, upload.single('file'), verifyCsrf, async (req, res, next) => {
  try {
    if (!/^\d+$/.test(req.params.id) || !req.file) return next();
    const { changes } = await req.app.locals.db.run('UPDATE todos SET attachment = ? WHERE id = ? AND user_id = ?', [
      req.file.filename,
      req.params.id,
      req.session.userId,
    ]);
    if (changes === 0) {
      fs.unlinkSync(req.file.path);
      return next();
    }
    return res.redirect(`/todos/${req.params.id}`);
  } catch (err) {
    return next(err);
  }
});

// A user may download only their own exports and the attachments of their own todos.
router.get('/files/download', requireLogin, async (req, res, next) => {
  try {
    const name = String(req.query.name || '');
    const filesDir = path.resolve(req.app.locals.dataDir, 'files');
    const target = path.resolve(filesDir, name);
    if (path.basename(name) !== name || !target.startsWith(filesDir + path.sep)) {
      return res.status(400).render('error', { status: 400, message: 'Invalid file name' });
    }
    const userId = req.session.userId;
    const isOwnExport = name.startsWith(`export-${userId}-`);
    const attachment = isOwnExport
      ? null
      : await req.app.locals.db.get('SELECT id FROM todos WHERE attachment = ? AND user_id = ?', [name, userId]);
    if (!isOwnExport && !attachment) return next();
    // res.download sends Content-Disposition: attachment so uploads are never rendered in the app's origin.
    return res.download(target, name, (err) => {
      if (err) next(err.code === 'ENOENT' ? undefined : err);
    });
  } catch (err) {
    return next(err);
  }
});

module.exports = { router };
