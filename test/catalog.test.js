// Intentionally vulnerable demo - do not deploy
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { VULN_PINS } = require('./pins');

const root = path.join(__dirname, '..');
const CATEGORIES = [
  'Injection',
  'Access control',
  'Session',
  'Auth',
  'CSRF',
  'Hardcoded credentials',
  'Untrusted data',
  'Direct dependency',
  'Transitive dependency',
  'Misc',
];

function parseRows() {
  const text = fs.readFileSync(path.join(root, 'VULNERABILITIES.md'), 'utf8');
  return text
    .split('\n')
    .filter((line) => /^\|\s*V-\d+\s*\|/.test(line))
    .map((line) => {
      const cells = line.split('|').slice(1, -1).map((c) => c.trim());
      const [id, category, cwe, location, anchorCell, description, type, fix] = cells;
      const [file, lineNo] = location.replace(/`/g, '').split(':');
      return { id, category, cwe, file, line: Number(lineNo), anchor: anchorCell.replace(/^`|`$/g, ''), description, type, fix };
    });
}

test('every row points at a real file and line containing its anchor', () => {
  const rows = parseRows();
  assert.ok(rows.length > 0, 'catalog has no rows');
  for (const row of rows) {
    const file = path.join(root, row.file);
    assert.ok(fs.existsSync(file), `${row.id}: ${row.file} does not exist`);
    const lines = fs.readFileSync(file, 'utf8').split('\n');
    assert.ok(row.line >= 1 && row.line <= lines.length, `${row.id}: line ${row.line} out of range`);
    assert.ok(lines[row.line - 1].includes(row.anchor), `${row.id}: line ${row.line} of ${row.file} lacks anchor ${row.anchor}`);
  }
});

test('ids are unique and sequential', () => {
  const ids = parseRows().map((r) => Number(r.id.slice(2)));
  assert.deepEqual(ids, ids.map((_, i) => i + 1));
});

test('every spec category is present', () => {
  const present = new Set(parseRows().map((r) => r.category));
  for (const category of CATEGORIES) assert.ok(present.has(category), `missing category ${category}`);
});

test('every row has a CWE, a type and a remediation pointer', () => {
  for (const row of parseRows()) {
    assert.match(row.cwe, /^CWE-\d+$|^CVE\/GHSA$/, `${row.id}: bad CWE cell`);
    assert.ok(['SAST', 'SCA'].includes(row.type), `${row.id}: type must be SAST or SCA`);
    assert.ok(row.fix.length > 0, `${row.id}: missing fixed-copy pointer`);
  }
});

test('dependency rows exist for every pinned package', () => {
  const sca = parseRows().filter((r) => r.type === 'SCA');
  for (const name of Object.keys(VULN_PINS)) {
    assert.ok(sca.some((r) => r.anchor.includes(`"${name}"`) || r.anchor.includes(`node_modules/${name}"`)), `no SCA row for ${name}`);
  }
});
