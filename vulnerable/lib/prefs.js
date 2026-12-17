// Intentionally vulnerable demo - do not deploy
const serialize = require('node-serialize');

function readPrefs(req, res, next) {
  res.locals.theme = 'light';
  const raw = req.cookies && req.cookies.prefs;
  if (raw) {
    try {
      const prefs = serialize.unserialize(Buffer.from(raw, 'base64').toString());
      if (prefs && prefs.theme) res.locals.theme = prefs.theme;
    } catch (err) {
      console.warn('ignoring malformed prefs cookie:', err.message);
    }
  }
  next();
}

module.exports = { readPrefs };
