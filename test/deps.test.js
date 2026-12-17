// Intentionally vulnerable demo - do not deploy
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { VULN_PINS, lockedVersions } = require('./pins');

const root = path.join(__dirname, '..');
const readJson = (p) => JSON.parse(fs.readFileSync(path.join(root, p), 'utf8'));

test('vulnerable lockfile contains every pinned version', () => {
  const lock = readJson('vulnerable/package-lock.json');
  for (const [name, version] of Object.entries(VULN_PINS)) {
    assert.ok(lockedVersions(lock, name).includes(version), `${name}@${version} missing`);
  }
});

test('qs, body-parser, path-to-regexp, cookie, dicer are transitive only', () => {
  const pkg = readJson('vulnerable/package.json');
  for (const name of ['qs', 'body-parser', 'path-to-regexp', 'cookie', 'dicer']) {
    assert.equal(pkg.dependencies[name], undefined, `${name} must not be a direct dependency`);
  }
});

const fixedLock = path.join(root, 'fixed/package-lock.json');
test('fixed lockfile contains none of the pinned versions', { skip: !fs.existsSync(fixedLock) }, () => {
  const lock = readJson('fixed/package-lock.json');
  for (const [name, version] of Object.entries(VULN_PINS)) {
    assert.ok(!lockedVersions(lock, name).includes(version), `fixed still has ${name}@${version}`);
  }
});
