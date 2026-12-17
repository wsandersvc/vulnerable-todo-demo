// Intentionally vulnerable demo - do not deploy
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const zlib = require('node:zlib');
const { ROOT, SEED, APPS, describeApps, freshUser, todoIdByTitle, startApp } = require('./helpers');

describeApps((getCtx) => {
  test('register then login then reach /todos', async () => {
    const { client } = await freshUser(getCtx());
    const res = await client.get('/todos');
    assert.equal(res.status, 200);
  });

  test('unauthenticated /todos redirects to /login', async () => {
    const res = await getCtx().newClient().get('/todos');
    assert.equal(res.status, 302);
    assert.equal(res.location, '/login');
  });

  test('wrong password returns 401', async () => {
    const res = await getCtx().newClient().login('alice', 'not-the-password');
    assert.equal(res.status, 401);
  });

  test('duplicate username returns 409', async () => {
    const client = getCtx().newClient();
    const first = await client.submit('/register', { username: 'dupe-user', password: 'x1' });
    assert.equal(first.status, 302);
    const second = await client.submit('/register', { username: 'dupe-user', password: 'x1' });
    assert.equal(second.status, 409);
  });

  test('create, view, edit, mark done and delete own todo', async () => {
    const { client } = await freshUser(getCtx(), 'crud');
    const created = await client.submit('/todos', { title: 'Write tests', notes: 'first' });
    assert.equal(created.status, 302);
    const id = await todoIdByTitle(client, 'Write tests');
    assert.ok(id, 'todo should appear in the list');
    const view = await client.get(`/todos/${id}`);
    assert.equal(view.status, 200);
    assert.match(view.text, /Write tests/);
    const edited = await client.submit(`/todos/${id}`, { title: 'Write more tests', notes: 'second', done: '1' });
    assert.equal(edited.status, 302);
    assert.match((await client.get(`/todos/${id}`)).text, /Write more tests/);
    assert.match((await client.get('/todos')).text, /class="done"/);
    const deleted = await client.submit(`/todos/${id}/delete`, {});
    assert.equal(deleted.status, 302);
    assert.equal((await client.get(`/todos/${id}`)).status, 404);
  });

  test('non-numeric and unknown todo ids return 404', async () => {
    const { client } = await freshUser(getCtx(), 'ids');
    assert.equal((await client.get('/todos/abc')).status, 404);
    assert.equal((await client.get('/todos/99999')).status, 404);
  });

  test('profile update returns merged settings', async () => {
    const { client } = await freshUser(getCtx(), 'prof');
    const res = await client.submit('/profile', { displayName: 'A' }, { json: true });
    assert.equal(res.status, 200);
    assert.equal(JSON.parse(res.text).settings.displayName, 'A');
  });

  test('share link round-trip', async () => {
    const alice = getCtx().newClient();
    await alice.login('alice', 'password1');
    const shared = await alice.submit('/todos/2/share', {});
    assert.equal(shared.status, 200);
    const link = shared.text.trim();
    assert.match(link, /^\/shared\/.+/);
    const anon = getCtx().newClient();
    const page = await anon.get(link);
    assert.equal(page.status, 200);
    assert.match(page.text, /Buy groceries/);
    assert.equal((await anon.get(`${link}x`)).status, 400);
  });

  test('admin page lists users for admin', async () => {
    const admin = getCtx().newClient();
    await admin.login('admin', 'admin123');
    const res = await admin.get('/admin');
    assert.equal(res.status, 200);
    assert.match(res.text, /alice/);
  });

  test('export writes a gzip file the owner can download', async () => {
    const { client } = await freshUser(getCtx(), 'export');
    await client.submit('/todos', { title: 'exported-todo', notes: '' });
    const res = await client.get('/todos/export?name=mine');
    assert.equal(res.status, 200);
    const file = res.text.trim().match(/^exported:(.+\.csv\.gz)$/);
    assert.ok(file, res.text);
    const onDisk = fs.readFileSync(path.join(getCtx().dataDir, 'files', file[1]));
    assert.match(zlib.gunzipSync(onDisk).toString(), /exported-todo/);
    const download = await client.get(`/files/download?name=${encodeURIComponent(file[1])}`);
    assert.equal(download.status, 200);
  });

  test('upload then download round-trips', async () => {
    const { client } = await freshUser(getCtx(), 'upload');
    await client.submit('/todos', { title: 'with-file', notes: '' });
    const id = await todoIdByTitle(client, 'with-file');
    const up = await client.upload(`/todos/${id}/attachment`, { filename: 'hello.txt', content: 'hello attachment' });
    assert.equal(up.status, 302);
    const page = (await client.get(`/todos/${id}`)).text;
    const link = page.match(/href="(\/files\/download\?name=[^"]+)"/);
    assert.ok(link, 'attachment link should be shown');
    const file = await client.get(link[1]);
    assert.equal(file.status, 200);
    assert.equal(file.text, 'hello attachment');
  });

  test('non-string title or notes return 400, not 500', async () => {
    const { client } = await freshUser(getCtx(), 'types');
    assert.equal((await client.submit('/todos', { title: 1, notes: '' }, { json: true })).status, 400);
    assert.equal((await client.submit('/todos', { title: 'ok', notes: 5 }, { json: true })).status, 400);
    assert.equal((await client.submit('/todos', { 'title[]': 'x' })).status, 400);
    await client.submit('/todos', { title: 'typed', notes: '' });
    const id = await todoIdByTitle(client, 'typed');
    assert.equal((await client.submit(`/todos/${id}`, { title: ['x'], notes: '' }, { json: true })).status, 400);
  });

  test('markdown formatting still renders in notes', async () => {
    const { client } = await freshUser(getCtx(), 'md-ok');
    await client.submit('/todos', { title: 'md-ok-todo', notes: '**bold** and [site](https://example.com/a)' });
    const id = await todoIdByTitle(client, 'md-ok-todo');
    const page = (await client.get(`/todos/${id}`)).text;
    assert.match(page, /<strong>bold<\/strong>/);
    assert.match(page, /href="https:\/\/example\.com\/a"/);
  });

  test('export works when the data directory path contains spaces', async () => {
    const spaced = await startApp(getCtx().name, { dirPrefix: 'demo with spaces ' });
    try {
      const { client } = await freshUser(spaced, 'spaces');
      const res = await client.get('/todos/export?name=spaced');
      assert.equal(res.status, 200, res.text.slice(0, 200));
    } finally {
      await spaced.close();
    }
  });

  test('empty title returns 400', async () => {
    const { client } = await freshUser(getCtx(), 'empty');
    const res = await client.submit('/todos', { title: '   ', notes: '' });
    assert.equal(res.status, 400);
  });
});

for (const name of APPS) {
  test(`seed is idempotent across restarts [${name}]`, async () => {
    const { openDb } = require(path.join(ROOT, name, 'db.js'));
    const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'seed-')), 'todos.db');
    const first = await openDb(file, { seed: SEED });
    await first.close();
    const second = await openDb(file, { seed: SEED });
    const users = await second.all('SELECT username FROM users');
    await second.close();
    assert.equal(users.length, 3);
  });
}
