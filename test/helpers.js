// Intentionally vulnerable demo - do not deploy
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { describe, before, after } = require('node:test');

const ROOT = path.join(__dirname, '..');

const SEED = [
  { username: 'admin', password: 'admin123', role: 'admin', todos: ['Rotate server keys'] },
  { username: 'alice', password: 'password1', role: 'user', todos: ['Buy groceries', 'Alice private note'] },
  { username: 'bob', password: 'hunter2', role: 'user', todos: ['Bob secret plan', 'Pay rent'] },
];

const APPS = ['vulnerable'];
if (fs.existsSync(path.join(ROOT, 'fixed', 'server.js'))) APPS.push('fixed');

class Client {
  constructor(baseUrl) {
    this.baseUrl = baseUrl;
    this.jar = new Map();
  }

  cookie(name) {
    return this.jar.get(name);
  }

  setCookie(name, value) {
    this.jar.set(name, value);
  }

  _store(res) {
    for (const sc of res.headers.getSetCookie()) {
      const [pair] = sc.split(';');
      const i = pair.indexOf('=');
      const name = pair.slice(0, i).trim();
      const value = pair.slice(i + 1);
      if (value === '' || /expires=Thu, 01 Jan 1970/i.test(sc)) this.jar.delete(name);
      else this.jar.set(name, value);
    }
  }

  async _fetch(p, init = {}) {
    const headers = { ...(init.headers || {}) };
    const cookie = [...this.jar].map(([k, v]) => `${k}=${v}`).join('; ');
    if (cookie && !headers.cookie) headers.cookie = cookie;
    const res = await fetch(this.baseUrl + p, { redirect: 'manual', ...init, headers });
    this._store(res);
    const text = await res.text();
    return {
      status: res.status,
      headers: res.headers,
      text,
      location: res.headers.get('location'),
      setCookies: res.headers.getSetCookie(),
    };
  }

  get(p, { headers } = {}) {
    return this._fetch(p, { method: 'GET', headers });
  }

  async csrfToken() {
    const res = await this.get('/login');
    const m = res.text.match(/name="csrf-token" content="([^"]*)"/);
    return m ? m[1] : '';
  }

  async submit(p, fields, { json = false, raw, headers = {}, skipCsrf = false } = {}) {
    const h = { ...headers };
    let token = '';
    if (!skipCsrf) {
      token = await this.csrfToken();
      if (token) h['x-csrf-token'] = token;
    }
    let body;
    if (raw !== undefined) {
      body = raw;
      h['content-type'] = json ? 'application/json' : 'application/x-www-form-urlencoded';
    } else if (json) {
      body = JSON.stringify(fields);
      h['content-type'] = 'application/json';
    } else {
      const params = new URLSearchParams(fields || {});
      if (token) params.set('_csrf', token);
      body = params.toString();
      h['content-type'] = 'application/x-www-form-urlencoded';
    }
    return this._fetch(p, { method: 'POST', body, headers: h });
  }

  async upload(p, { field = 'file', filename, content }, { skipCsrf = false, fieldOnly = false } = {}) {
    const headers = {};
    const form = new FormData();
    if (!skipCsrf) {
      const token = await this.csrfToken();
      if (token) {
        if (!fieldOnly) headers['x-csrf-token'] = token;
        form.append('_csrf', token);
      }
    }
    form.append(field, new Blob([content]), filename);
    return this._fetch(p, { method: 'POST', body: form, headers });
  }

  login(username, password) {
    return this.submit('/login', { username, password });
  }
}

async function startApp(name, { dirPrefix = `demo-${name}-` } = {}) {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), dirPrefix));
  const { createApp } = require(path.join(ROOT, name, 'server.js'));
  const { app, close } = await createApp({ dbPath: ':memory:', dataDir, seed: SEED });
  const server = await new Promise((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });
  const baseUrl = `http://127.0.0.1:${server.address().port}`;
  return {
    name,
    flawed: name === 'vulnerable',
    baseUrl,
    dataDir,
    newClient: () => new Client(baseUrl),
    async close() {
      server.closeAllConnections();
      await new Promise((resolve) => server.close(resolve));
      await close();
      fs.rmSync(dataDir, { recursive: true, force: true });
    },
  };
}

function describeApps(fn) {
  for (const name of APPS) {
    describe(name, () => {
      let ctx;
      before(async () => {
        ctx = await startApp(name);
      });
      after(async () => {
        await ctx.close();
      });
      fn(() => ctx, name === 'vulnerable');
    });
  }
}

// Registers a uniquely named user and returns a logged-in client.
async function freshUser(ctx, prefix = 'user') {
  const username = `${prefix}-${crypto.randomBytes(4).toString('hex')}`;
  const password = 'pw-' + crypto.randomBytes(4).toString('hex');
  const client = ctx.newClient();
  const reg = await client.submit('/register', { username, password });
  if (reg.status !== 302) throw new Error(`register failed: ${reg.status}`);
  const login = await client.login(username, password);
  if (login.status !== 302) throw new Error(`login failed: ${login.status}`);
  return { client, username, password };
}

const escapeRegExp = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

// Finds the id of the todo with this exact (unescaped) title in the client's /todos list.
async function todoIdByTitle(client, title) {
  const res = await client.get('/todos');
  const m = res.text.match(new RegExp(`href="/todos/(\\d+)">${escapeRegExp(title)}<`));
  return m ? Number(m[1]) : null;
}

module.exports = { ROOT, SEED, APPS, Client, startApp, describeApps, freshUser, todoIdByTitle };
