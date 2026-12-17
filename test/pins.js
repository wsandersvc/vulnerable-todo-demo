// Intentionally vulnerable demo - do not deploy
const VULN_PINS = {
  express: '4.17.1',
  ejs: '3.1.6',
  lodash: '4.17.10',
  'node-serialize': '0.0.4',
  jsonwebtoken: '8.5.1',
  marked: '0.7.0',
  multer: '1.4.2',
  'cookie-parser': '1.4.5',
  'express-session': '1.17.1',
  qs: '6.7.0',
  'body-parser': '1.19.0',
  'path-to-regexp': '0.1.7',
  cookie: '0.4.0',
  dicer: '0.2.5',
};

function lockedVersions(lock, name) {
  const suffix = `node_modules/${name}`;
  return Object.entries(lock.packages || {})
    .filter(([key]) => key === suffix || key.endsWith(`/${suffix}`))
    .map(([, pkg]) => pkg.version);
}

module.exports = { VULN_PINS, lockedVersions };
