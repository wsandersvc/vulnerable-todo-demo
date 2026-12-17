// Remediated counterpart of ../vulnerable
const fs = require('fs');
const path = require('path');
const express = require('express');
const multer = require('multer');
const session = require('express-session');
const cookieParser = require('cookie-parser');
const helmet = require('helmet');
const config = require('./config');
const { openDb } = require('./db');
const auth = require('./routes/auth');
const todos = require('./routes/todos');
const profile = require('./routes/profile');
const share = require('./routes/share');
const admin = require('./routes/admin');
const files = require('./routes/files');
const { readPrefs } = require('./lib/prefs');
const { csrfMiddleware } = require('./lib/csrf');

async function createApp(opts = {}) {
  const dataDir = opts.dataDir || path.join(__dirname, 'data');
  const dbPath = opts.dbPath || path.join(dataDir, 'todos.db');
  fs.mkdirSync(path.join(dataDir, 'files'), { recursive: true });
  const db = await openDb(dbPath, { seed: opts.seed });

  const app = express();
  app.locals.db = db;
  app.locals.dataDir = dataDir;
  app.set('view engine', 'ejs');
  app.set('views', path.join(__dirname, 'views'));

  app.use((req, res, next) => {
    // Defaults so error pages render even when a request fails before the session/CSRF middleware.
    res.locals.csrfToken = '';
    next();
  });
  app.use(helmet());
  app.use(express.json());
  app.use(express.urlencoded({ extended: true }));
  app.use(cookieParser());
  app.use(
    session({
      name: 'sid',
      secret: config.sessionSecret,
      resave: false,
      saveUninitialized: false,
      cookie: { httpOnly: true, sameSite: 'lax', secure: process.env.NODE_ENV === 'production' },
    })
  );
  app.use(csrfMiddleware);

  app.use(readPrefs);

  app.get('/', (req, res) => res.redirect('/todos'));
  app.use(auth.router);
  app.use(files.router);
  app.use(todos.router);
  app.use(profile.router);
  app.use(share.router);
  app.use(admin.router);

  app.use((req, res) => res.status(404).render('error', { status: 404, message: 'Not Found' }));
  // eslint-disable-next-line no-unused-vars
  app.use((err, req, res, next) => {
    let status = err.status >= 400 && err.status < 500 ? err.status : 500;
    if (err instanceof multer.MulterError) status = err.code === 'LIMIT_FILE_SIZE' ? 413 : 400;
    if (status === 500) console.error(err);
    const messages = { 413: 'File too large', 500: 'Internal Server Error' };
    res.status(status).render('error', { status, message: messages[status] || 'Bad Request' });
  });

  return { app, close: () => db.close() };
}

module.exports = { createApp };

if (require.main === module) {
  const port = Number(process.env.PORT) || 3001;
  createApp().then(({ app }) => {
    app.listen(port, '127.0.0.1', () => {
      console.log(`Fixed demo listening on http://127.0.0.1:${port}`);
    });
  });
}
