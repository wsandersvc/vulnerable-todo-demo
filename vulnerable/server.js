// Intentionally vulnerable demo - do not deploy
const fs = require('fs');
const path = require('path');
const express = require('express');
const session = require('express-session');
const cookieParser = require('cookie-parser');
const config = require('./config');
const { openDb } = require('./db');
const auth = require('./routes/auth');
const todos = require('./routes/todos');
const profile = require('./routes/profile');
const share = require('./routes/share');
const admin = require('./routes/admin');
const files = require('./routes/files');
const { readPrefs } = require('./lib/prefs');

let sessionCounter = 0;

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

  app.use(express.json());
  app.use(express.urlencoded({ extended: true }));
  app.use(cookieParser());
  app.use(
    session({
      name: 'sid',
      secret: config.sessionSecret,
      resave: false,
      saveUninitialized: true,
      genid: () => `sess-${++sessionCounter}`,
      cookie: { httpOnly: false, secure: false, sameSite: 'none' },
    })
  );
  app.use((req, res, next) => {
    res.locals.user = null;
    res.locals.csrfToken = null;
    next();
  });

  app.use(readPrefs);

  app.get('/', (req, res) => res.redirect('/todos'));
  app.use(auth.router);
  app.use(files.router);
  app.use(todos.router);
  app.use(profile.router);
  app.use(share.router);
  app.use(admin.router);

  app.use((req, res) => res.status(404).render('error', { status: 404, message: 'Not Found', stack: '' }));
  // eslint-disable-next-line no-unused-vars
  app.use((err, req, res, next) => {
    const status = err.status || 500;
    res.status(status).render('error', { status, message: err.message, stack: err.stack });
  });

  return { app, close: () => db.close() };
}

module.exports = { createApp };

if (require.main === module) {
  const port = Number(process.env.PORT) || 3000;
  createApp().then(({ app }) => {
    app.listen(port, '127.0.0.1', () => {
      console.log(`Vulnerable demo listening on http://127.0.0.1:${port}`);
      console.log(`Using AWS key ${config.awsAccessKeyId} / secret ${config.awsSecretAccessKey}, db password ${config.dbPassword}`);
    });
  });
}
