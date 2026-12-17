// Remediated counterpart of ../vulnerable
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { ROOT } = require('./helpers');

const configPath = path.join(ROOT, 'fixed', 'config.js');
const skip = !fs.existsSync(configPath);

function loadConfig(env) {
  return execFileSync(process.execPath, ['-e', `require(${JSON.stringify(configPath)})`], {
    env: { PATH: process.env.PATH, ...env },
    stdio: 'pipe',
  });
}

test('placeholder or short ADMIN_PASSWORD is rejected', { skip }, () => {
  assert.throws(() => loadConfig({ ADMIN_PASSWORD: 'change-me' }), /ADMIN_PASSWORD/);
  assert.throws(() => loadConfig({ ADMIN_PASSWORD: 'change-me-to-a-long-random-string' }), /ADMIN_PASSWORD/);
  assert.throws(() => loadConfig({ ADMIN_PASSWORD: 'short1' }), /ADMIN_PASSWORD/);
});

test('placeholder SESSION_SECRET and JWT_SECRET are rejected', { skip }, () => {
  assert.throws(() => loadConfig({ SESSION_SECRET: 'change-me-to-a-long-random-string' }), /SESSION_SECRET/);
  assert.throws(() => loadConfig({ JWT_SECRET: 'change-me-to-another-long-random-string' }), /JWT_SECRET/);
});

test('a strong ADMIN_PASSWORD and no variables at all are accepted', { skip }, () => {
  loadConfig({ ADMIN_PASSWORD: 'a-strong-passw0rd!' });
  loadConfig({});
});
