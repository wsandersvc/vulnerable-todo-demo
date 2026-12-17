// Remediated counterpart of ../vulnerable
const bcrypt = require('bcryptjs');
const sqlite3 = require('sqlite3');
const config = require('./config');

const BCRYPT_ROUNDS = 10;
const hashPassword = (password) => bcrypt.hash(String(password), BCRYPT_ROUNDS);
const verifyPassword = (password, hash) => bcrypt.compare(String(password), hash);

function wrap(raw) {
  return {
    all: (sql, params = []) =>
      new Promise((resolve, reject) => raw.all(sql, params, (err, rows) => (err ? reject(err) : resolve(rows)))),
    get: (sql, params = []) =>
      new Promise((resolve, reject) => raw.get(sql, params, (err, row) => (err ? reject(err) : resolve(row)))),
    run: (sql, params = []) =>
      new Promise((resolve, reject) =>
        raw.run(sql, params, function onRun(err) {
          if (err) reject(err);
          else resolve({ lastID: this.lastID, changes: this.changes });
        })
      ),
    close: () => new Promise((resolve, reject) => raw.close((err) => (err ? reject(err) : resolve()))),
  };
}

async function openDb(dbPath, opts = {}) {
  const raw = await new Promise((resolve, reject) => {
    const database = new sqlite3.Database(dbPath, (err) => (err ? reject(err) : resolve(database)));
  });
  const db = wrap(raw);
  await db.run(`CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'user',
    display_name TEXT,
    bio TEXT,
    settings TEXT
  )`);
  await db.run(`CREATE TABLE IF NOT EXISTS todos (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    title TEXT NOT NULL,
    notes TEXT,
    done INTEGER NOT NULL DEFAULT 0,
    attachment TEXT
  )`);
  const { n } = await db.get('SELECT COUNT(*) AS n FROM users');
  if (n === 0) {
    const seed = [...(opts.seed || [])];
    if (config.adminPassword && !seed.some((u) => u.username === 'admin')) {
      seed.push({ username: 'admin', password: config.adminPassword, role: 'admin', todos: [] });
    }
    for (const user of seed) {
      const { lastID } = await db.run('INSERT INTO users (username, password, role) VALUES (?, ?, ?)', [
        user.username,
        await hashPassword(user.password),
        user.role,
      ]);
      for (const title of user.todos) {
        await db.run('INSERT INTO todos (user_id, title, notes) VALUES (?, ?, ?)', [lastID, title, '']);
      }
    }
  }
  return db;
}

module.exports = { openDb, hashPassword, verifyPassword };
