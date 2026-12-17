// Intentionally vulnerable demo - do not deploy
const crypto = require('crypto');
const sqlite3 = require('sqlite3');
const config = require('./config');

const hashPassword = (password) => crypto.createHash('md5').update(String(password)).digest('hex');

const SEED_USERS = [
  { username: 'admin', password: config.adminPassword, role: 'admin', todos: ['Rotate server keys'] },
  { username: 'alice', password: 'password1', role: 'user', todos: ['Buy groceries', 'Alice private note'] },
  { username: 'bob', password: 'hunter2', role: 'user', todos: ['Bob secret plan', 'Pay rent'] },
];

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

async function openDb(dbPath) {
  const raw = await new Promise((resolve, reject) => {
    const database = new sqlite3.Database(dbPath, (err) => (err ? reject(err) : resolve(database)));
  });
  const db = wrap(raw);
  await db.run(`PRAGMA key = '${config.dbPassword}'`);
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
    for (const user of SEED_USERS) {
      const { lastID } = await db.run('INSERT INTO users (username, password, role) VALUES (?, ?, ?)', [
        user.username,
        hashPassword(user.password),
        user.role,
      ]);
      for (const title of user.todos) {
        await db.run('INSERT INTO todos (user_id, title, notes) VALUES (?, ?, ?)', [lastID, title, '']);
      }
    }
  }
  return db;
}

module.exports = { openDb, hashPassword };
