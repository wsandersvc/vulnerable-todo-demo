// Intentionally vulnerable demo - do not deploy
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const zlib = require('node:zlib');
const path = require('node:path');
const { ROOT, describeApps, freshUser, todoIdByTitle } = require('./helpers');

// Forging a share token needs the demo's hardcoded secret and its (old) jsonwebtoken.
const jwt = require(path.join(ROOT, 'vulnerable', 'node_modules', 'jsonwebtoken'));
const vulnerableConfig = require(path.join(ROOT, 'vulnerable', 'config.js'));

describeApps((getCtx, flawed) => {
  test('login SQL injection', async () => {
    const client = getCtx().newClient();
    const res = await client.submit('/login', { username: "admin' --", password: 'x' });
    if (flawed) {
      assert.equal(res.status, 302);
      const page = await client.get('/todos');
      assert.match(page.text, /Rotate server keys/);
    } else {
      assert.equal(res.status, 401);
    }
  });

  test('session id is predictable', async () => {
    const client = getCtx().newClient();
    await client.get('/login');
    const sid = decodeURIComponent(client.cookie('sid'));
    assert.equal(/^s:sess-\d+\./.test(sid), flawed);
  });

  test('session fixation: sid unchanged by login', async () => {
    const client = getCtx().newClient();
    await client.get('/login');
    const before = client.cookie('sid');
    const res = await client.login('bob', 'hunter2');
    assert.equal(res.status, 302);
    assert.equal(client.cookie('sid') === before, flawed);
  });

  test('session cookie flags', async () => {
    const res = await getCtx().newClient().get('/login');
    const sid = res.setCookies.find((c) => c.startsWith('sid='));
    assert.ok(sid, 'sid cookie should be set');
    assert.equal(/httponly/i.test(sid), !flawed);
  });

  test('logout does not invalidate the session', async () => {
    const { client } = await freshUser(getCtx(), 'logout');
    const saved = client.cookie('sid');
    await client.submit('/logout', {});
    const replay = getCtx().newClient();
    replay.setCookie('sid', saved);
    const res = await replay.get('/todos');
    assert.equal(res.status, flawed ? 200 : 302);
  });

  test('open redirect', async () => {
    const client = getCtx().newClient();
    const res = await client.submit('/login?next=https://evil.example', { username: 'bob', password: 'hunter2' });
    assert.equal(res.status, 302);
    assert.equal(res.location, flawed ? 'https://evil.example' : '/todos');
  });

  test('brute force is not limited', async () => {
    const client = getCtx().newClient();
    const statuses = [];
    for (let i = 0; i < 8; i++) statuses.push((await client.login('carol-nobody', `bad${i}`)).status);
    if (flawed) assert.ok(statuses.every((s) => s === 401), statuses.join(','));
    else assert.ok(statuses.includes(429), statuses.join(','));
  });

  test('error pages leak stack traces', async () => {
    const res = await getCtx().newClient().submit('/login', null, { raw: '{bad', json: true });
    if (flawed) {
      assert.match(res.text, /SyntaxError/);
      assert.match(res.text, /node_modules/);
    } else {
      assert.equal(res.status, 400);
      assert.doesNotMatch(res.text, /SyntaxError|node_modules/);
    }
  });

  test('security headers', async () => {
    const res = await getCtx().newClient().get('/login');
    assert.equal(res.headers.has('x-powered-by'), flawed);
    assert.equal(res.headers.has('x-content-type-options'), !flawed);
  });

  test('IDOR read', async () => {
    const alice = getCtx().newClient();
    await alice.login('alice', 'password1');
    const res = await alice.get('/todos/4');
    if (flawed) {
      assert.equal(res.status, 200);
      assert.match(res.text, /Bob secret plan/);
    } else {
      assert.equal(res.status, 404);
    }
  });

  test('IDOR write', async () => {
    const victim = await freshUser(getCtx(), 'victim');
    await victim.client.submit('/todos', { title: 'victim-todo', notes: '' });
    const id = await todoIdByTitle(victim.client, 'victim-todo');
    assert.equal((await victim.client.get(`/todos/${id}`)).status, 200);
    const alice = getCtx().newClient();
    await alice.login('alice', 'password1');
    await alice.submit(`/todos/${id}/delete`, {});
    const res = await victim.client.get(`/todos/${id}`);
    assert.equal(res.status, flawed ? 404 : 200);
  });

  test('CSRF: state change without token', async () => {
    const { client } = await freshUser(getCtx(), 'csrf');
    const res = await client.submit('/todos', { title: 'csrf-probe', notes: '' }, { skipCsrf: true, headers: { origin: 'http://evil.example' } });
    if (flawed) {
      assert.equal(res.status, 302);
      assert.match((await client.get('/todos')).text, /csrf-probe/);
    } else {
      assert.equal(res.status, 403);
    }
  });

  test('stored XSS in todo title', async () => {
    const { client } = await freshUser(getCtx(), 'sxss');
    await client.submit('/todos', { title: '<script>alert(1)</script>', notes: '' });
    const page = (await client.get('/todos')).text;
    if (flawed) {
      assert.ok(page.includes('<script>alert(1)</script>'));
    } else {
      assert.ok(!page.includes('<script>alert(1)</script>'));
      assert.ok(page.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
    }
  });

  test('reflected XSS in search term', async () => {
    const { client } = await freshUser(getCtx(), 'rxss');
    const payload = '<img src=x onerror=alert(1)>';
    const page = (await client.get(`/todos?q=${encodeURIComponent(payload)}`)).text;
    assert.equal(page.includes(payload), flawed);
  });

  test('markdown notes allow javascript: links', async () => {
    const { client } = await freshUser(getCtx(), 'md');
    await client.submit('/todos', { title: 'md-note', notes: '[x](javascript:alert(1))' });
    const id = await todoIdByTitle(client, 'md-note');
    const page = (await client.get(`/todos/${id}`)).text;
    assert.equal(page.includes('href="javascript:'), flawed);
  });

  test('search SQL injection', async () => {
    const alice = getCtx().newClient();
    await alice.login('alice', 'password1');
    const page = (await alice.get(`/todos?q=${encodeURIComponent("' OR 1=1 --")}`)).text;
    assert.equal(page.includes('Bob secret plan'), flawed);
  });

  test('apostrophe search keeps the server alive', async () => {
    const { client } = await freshUser(getCtx(), 'apos');
    const res = await client.get(`/todos?q=${encodeURIComponent("'")}`);
    assert.equal(res.status, flawed ? 500 : 200);
    assert.equal((await client.get('/todos')).status, 200);
  });

  test('prototype pollution via profile merge', async (t) => {
    t.after(() => {
      delete Object.prototype.polluted;
    });
    const { client } = await freshUser(getCtx(), 'proto');
    await client.submit('/profile', null, { raw: '{"constructor":{"prototype":{"polluted":"yes"}}}', json: true });
    assert.equal(({}).polluted, flawed ? 'yes' : undefined);
  });

  test('unsafe deserialization of prefs cookie', async (t) => {
    t.after(() => {
      delete globalThis.__ndPwned;
    });
    const payload = '{"theme":"_$$ND_FUNC$$_function(){globalThis.__ndPwned=true}()"}';
    const client = getCtx().newClient();
    client.setCookie('prefs', Buffer.from(payload).toString('base64'));
    await client.get('/login');
    assert.equal(globalThis.__ndPwned, flawed ? true : undefined);
  });

  test('admin page open to any logged-in user', async () => {
    const bob = getCtx().newClient();
    await bob.login('bob', 'hunter2');
    assert.equal((await bob.get('/admin')).status, flawed ? 200 : 403);
  });

  test('role cookie is trusted for admin actions', async () => {
    const attacker = await freshUser(getCtx(), 'attacker');
    const victim = await freshUser(getCtx(), 'victim-user');
    const admin = getCtx().newClient();
    await admin.login('admin', 'admin123');
    const listing = (await admin.get('/admin')).text;
    const row = listing.match(new RegExp(`data-username="${victim.username}"[\\s\\S]*?/admin/users/(\\d+)/delete`));
    assert.ok(row, 'victim should be listed');
    attacker.client.setCookie('role', 'admin');
    const res = await attacker.client.submit(`/admin/users/${row[1]}/delete`, {});
    const after = (await admin.get('/admin')).text;
    if (flawed) {
      assert.equal(res.status, 302);
      assert.ok(!after.includes(`data-username="${victim.username}"`));
    } else {
      assert.equal(res.status, 403);
      assert.ok(after.includes(`data-username="${victim.username}"`));
    }
  });

  test('share token is forgeable with the hardcoded secret', async () => {
    const forged = jwt.sign({ todoId: 4 }, vulnerableConfig.jwtSecret);
    const res = await getCtx().newClient().get(`/shared/${forged}`);
    if (flawed) {
      assert.equal(res.status, 200);
      assert.match(res.text, /Bob secret plan/);
    } else {
      assert.equal(res.status, 400);
    }
  });

  test('command injection in export name', async () => {
    const { client } = await freshUser(getCtx(), 'cmdi');
    const marker = path.join(getCtx().dataDir, `pwned-${Date.now()}`);
    const res = await client.get(`/todos/export?name=${encodeURIComponent(`x; touch ${marker} #`)}`);
    assert.equal(fs.existsSync(marker), flawed);
    if (!flawed) assert.equal(res.status, 400);
  });

  test('path traversal in download', async () => {
    const { client } = await freshUser(getCtx(), 'trav');
    fs.writeFileSync(path.join(getCtx().dataDir, 'secret.txt'), 'TOPSECRET');
    const res = await client.get('/files/download?name=../secret.txt');
    if (flawed) {
      assert.equal(res.status, 200);
      assert.equal(res.text, 'TOPSECRET');
    } else {
      assert.ok([400, 404].includes(res.status), String(res.status));
      assert.doesNotMatch(res.text, /TOPSECRET/);
    }
  });

  test('IDOR edit', async () => {
    const victim = await freshUser(getCtx(), 'edit-victim');
    await victim.client.submit('/todos', { title: 'original-title', notes: '' });
    const id = await todoIdByTitle(victim.client, 'original-title');
    const alice = getCtx().newClient();
    await alice.login('alice', 'password1');
    await alice.submit(`/todos/${id}`, { title: 'hijacked-title', notes: '' });
    const page = (await victim.client.get(`/todos/${id}`)).text;
    assert.equal(page.includes('hijacked-title'), flawed);
  });

  test('IDOR share', async () => {
    const alice = getCtx().newClient();
    await alice.login('alice', 'password1');
    const res = await alice.submit('/todos/4/share', {});
    assert.equal(res.status, flawed ? 200 : 404);
  });

  test('IDOR attachment', async () => {
    const victim = await freshUser(getCtx(), 'att-victim');
    await victim.client.submit('/todos', { title: 'att-target', notes: '' });
    const id = await todoIdByTitle(victim.client, 'att-target');
    const alice = getCtx().newClient();
    await alice.login('alice', 'password1');
    const up = await alice.upload(`/todos/${id}/attachment`, { filename: 'planted.txt', content: 'planted' });
    assert.equal(up.status, flawed ? 302 : 404);
    const page = (await victim.client.get(`/todos/${id}`)).text;
    assert.equal(/files\/download\?name=/.test(page), flawed);
  });

  test('open redirect rejects protocol-relative and backslash targets', async () => {
    for (const next of ['//evil.example', '/\\evil.example']) {
      const client = getCtx().newClient();
      const res = await client.submit(`/login?next=${encodeURIComponent(next)}`, { username: 'bob', password: 'hunter2' });
      assert.equal(res.status, 302);
      if (flawed) assert.ok(res.location.includes('evil.example'), res.location);
      else assert.equal(res.location, '/todos');
    }
  });

  test('share tokens never expire', async () => {
    const alice = getCtx().newClient();
    await alice.login('alice', 'password1');
    const link = (await alice.submit('/todos/2/share', {})).text.trim();
    const payload = jwt.decode(link.replace('/shared/', ''));
    assert.equal(payload.exp === undefined, flawed);
  });

  test('any user can download any exported file', async () => {
    const owner = await freshUser(getCtx(), 'exp-owner');
    const other = await freshUser(getCtx(), 'exp-other');
    await owner.client.submit('/todos', { title: 'owner-only', notes: '' });
    const file = (await owner.client.get('/todos/export?name=private')).text.trim().replace('exported:', '');
    const res = await other.client.get(`/files/download?name=${encodeURIComponent(file)}`);
    assert.equal(res.status, flawed ? 200 : 404);
  });

  test('any user can download any attachment', async () => {
    const owner = await freshUser(getCtx(), 'att-owner');
    const other = await freshUser(getCtx(), 'att-other');
    await owner.client.submit('/todos', { title: 'att-private', notes: '' });
    const id = await todoIdByTitle(owner.client, 'att-private');
    await owner.client.upload(`/todos/${id}/attachment`, { filename: 'mine.txt', content: 'owner data' });
    const link = (await owner.client.get(`/todos/${id}`)).text.match(/href="(\/files\/download\?name=[^"]+)"/)[1];
    const res = await other.client.get(link);
    assert.equal(res.status, flawed ? 200 : 404);
    assert.equal((await owner.client.get(link)).status, 200);
  });

  test('uploaded files are served inline from the app origin', async () => {
    const { client } = await freshUser(getCtx(), 'inline');
    await client.submit('/todos', { title: 'inline-html', notes: '' });
    const id = await todoIdByTitle(client, 'inline-html');
    await client.upload(`/todos/${id}/attachment`, { filename: 'page.html', content: '<h1>hi</h1>' });
    const link = (await client.get(`/todos/${id}`)).text.match(/href="(\/files\/download\?name=[^"]+)"/)[1];
    const res = await client.get(link);
    assert.equal(res.status, 200);
    const disposition = res.headers.get('content-disposition') || '';
    assert.equal(/attachment/i.test(disposition), !flawed);
  });

  test('profile bio is rendered unescaped (stored XSS)', async () => {
    const { client } = await freshUser(getCtx(), 'bio');
    const bio = '<img src=x onerror=alert(2)>';
    await client.submit('/profile', { bio }, { json: true });
    const page = (await client.get('/profile')).text;
    assert.equal(page.includes(bio), flawed);
  });

  test('concurrent failed logins are limited', async () => {
    const results = await Promise.all(
      Array.from({ length: 12 }, (_, i) => getCtx().newClient().login('burst-user', `bad${i}`))
    );
    const statuses = results.map((r) => r.status);
    if (flawed) assert.ok(statuses.every((s) => s === 401), statuses.join(','));
    else assert.ok(statuses.includes(429), statuses.join(','));
  });

  test('CSRF token in the query string is not accepted', async () => {
    const { client } = await freshUser(getCtx(), 'qs-csrf');
    const token = await client.csrfToken();
    const res = await client.submit(`/todos?_csrf=${token}`, { title: 'qs-token', notes: '' }, { skipCsrf: true });
    assert.equal(res.status, flawed ? 302 : 403);
  });

  test('CSRF is enforced on multipart uploads', async () => {
    const { client } = await freshUser(getCtx(), 'up-csrf');
    await client.submit('/todos', { title: 'up-csrf-todo', notes: '' });
    const id = await todoIdByTitle(client, 'up-csrf-todo');
    const res = await client.upload(`/todos/${id}/attachment`, { filename: 'x.txt', content: 'x' }, { skipCsrf: true });
    assert.equal(res.status, flawed ? 302 : 403);
  });

  test('multipart upload accepts the token sent as a form field, like a browser form', async () => {
    const { client } = await freshUser(getCtx(), 'form-token');
    await client.submit('/todos', { title: 'form-token-todo', notes: '' });
    const id = await todoIdByTitle(client, 'form-token-todo');
    const res = await client.upload(`/todos/${id}/attachment`, { filename: 'f.txt', content: 'x' }, { fieldOnly: true });
    assert.equal(res.status, 302);
  });

  test('oversized upload is rejected with 413', async () => {
    const { client } = await freshUser(getCtx(), 'big');
    await client.submit('/todos', { title: 'big-upload', notes: '' });
    const id = await todoIdByTitle(client, 'big-upload');
    const res = await client.upload(`/todos/${id}/attachment`, { filename: 'big.bin', content: 'a'.repeat(1.2 * 1024 * 1024) });
    assert.equal(res.status, flawed ? 302 : 413);
  });

  test('deleted user keeps a working session', async () => {
    const victim = await freshUser(getCtx(), 'gone');
    const admin = getCtx().newClient();
    await admin.login('admin', 'admin123');
    const listing = (await admin.get('/admin')).text;
    const row = listing.match(new RegExp(`data-username="${victim.username}"[\\s\\S]*?/admin/users/(\\d+)/delete`));
    assert.ok(row, 'victim should be listed');
    assert.equal((await admin.submit(`/admin/users/${row[1]}/delete`, {})).status, 302);
    const res = await victim.client.get('/todos');
    assert.equal(res.status, flawed ? 200 : 302);
  });

  test('admin cannot delete their own account', { skip: flawed }, async () => {
    const admin = getCtx().newClient();
    await admin.login('admin', 'admin123');
    const res = await admin.submit('/admin/users/1/delete', {});
    assert.equal(res.status, 400);
    assert.equal((await admin.get('/admin')).status, 200);
  });

  test('login timing does not reveal whether a username exists', { skip: flawed }, async () => {
    const median = (values) => [...values].sort((a, b) => a - b)[Math.floor(values.length / 2)];
    const time = async (username) => {
      const client = getCtx().newClient();
      const token = await client.csrfToken();
      const start = process.hrtime.bigint();
      await client.submit('/login', { username, password: 'wrong-password' }, { skipCsrf: true, headers: { 'x-csrf-token': token } });
      return Number(process.hrtime.bigint() - start) / 1e6;
    };
    const known = [];
    const unknown = [];
    for (const name of ['alice', 'bob', 'alice', 'bob', 'alice']) known.push(await time(name));
    for (let i = 0; i < 5; i++) unknown.push(await time(`ghost-${i}`));
    assert.ok(median(unknown) >= median(known) * 0.5, `unknown ${median(unknown)}ms vs known ${median(known)}ms`);
  });

  test('CSV export neutralizes formula injection', async () => {
    const { client } = await freshUser(getCtx(), 'csv');
    await client.submit('/todos', { title: '=HYPERLINK("http://evil.example","x")', notes: '' });
    const file = (await client.get('/todos/export?name=csvcheck')).text.trim().replace('exported:', '');
    const csv = zlib.gunzipSync(fs.readFileSync(path.join(getCtx().dataDir, 'files', file))).toString();
    if (flawed) assert.match(csv, /,"=HYPERLINK/);
    else assert.match(csv, /,"'=HYPERLINK/);
  });

  // Keep last: exhausts the per-IP failure budget for this app instance.
  test('password spraying across usernames is limited per IP', async () => {
    const statuses = [];
    for (let i = 0; i < 40; i++) statuses.push((await getCtx().newClient().login(`spray-${i}`, 'Summer2026!')).status);
    if (flawed) assert.ok(statuses.every((s) => s === 401), statuses.join(','));
    else assert.ok(statuses.includes(429), statuses.join(','));
  });
});
