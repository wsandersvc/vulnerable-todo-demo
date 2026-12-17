// Remediated counterpart of ../vulnerable
const fs = require('fs');
const crypto = require('crypto');

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);
// Multipart bodies are only parsed by multer inside this one route, so its check runs there (see verifyCsrf).
const DEFERRED_MULTIPART_ROUTE = /^\/todos\/\d+\/attachment$/;

function tokenIsValid(req) {
  const supplied = (req.body && req.body._csrf) || req.get('x-csrf-token') || '';
  const expected = Buffer.from(req.session.csrf);
  const given = Buffer.from(String(supplied));
  return given.length === expected.length && crypto.timingSafeEqual(given, expected);
}

function reject(req, res) {
  if (req.file) fs.unlink(req.file.path, () => {});
  return res.status(403).render('error', { status: 403, message: 'Invalid CSRF token' });
}

function csrfMiddleware(req, res, next) {
  if (!req.session.csrf) req.session.csrf = crypto.randomBytes(32).toString('hex');
  res.locals.csrfToken = req.session.csrf;
  if (SAFE_METHODS.has(req.method)) return next();
  if (req.method === 'POST' && DEFERRED_MULTIPART_ROUTE.test(req.path) && req.is('multipart/form-data')) return next();
  return tokenIsValid(req) ? next() : reject(req, res);
}

// Runs after multer on the deferred multipart route, once the form fields are available.
function verifyCsrf(req, res, next) {
  return tokenIsValid(req) ? next() : reject(req, res);
}

module.exports = { csrfMiddleware, verifyCsrf };
