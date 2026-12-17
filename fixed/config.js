// Remediated counterpart of ../vulnerable
const crypto = require('crypto');

const PLACEHOLDER = /^change-me/i;

// Returns the variable's value, null when unset, and refuses placeholders (e.g. from .env.example) and short values.
function fromEnv(name, minLength) {
  const value = process.env[name];
  if (value === undefined || value === '') return null;
  if (PLACEHOLDER.test(value) || value.length < minLength) {
    throw new Error(`${name} is a placeholder or shorter than ${minLength} characters; set a real value or unset it`);
  }
  return value;
}

// Without SESSION_SECRET / JWT_SECRET, ephemeral random values are used
// (sessions and share links then do not survive a restart).
const random = () => crypto.randomBytes(32).toString('hex');

module.exports = {
  sessionSecret: fromEnv('SESSION_SECRET', 16) || random(),
  jwtSecret: fromEnv('JWT_SECRET', 16) || random(),
  adminPassword: fromEnv('ADMIN_PASSWORD', 12),
};
