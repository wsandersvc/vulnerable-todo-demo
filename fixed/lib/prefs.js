// Remediated counterpart of ../vulnerable
const THEMES = ['light', 'dark'];

function readPrefs(req, res, next) {
  res.locals.theme = 'light';
  const raw = req.cookies && req.cookies.prefs;
  if (raw) {
    try {
      const prefs = JSON.parse(Buffer.from(raw, 'base64').toString());
      if (prefs && THEMES.includes(prefs.theme)) res.locals.theme = prefs.theme;
    } catch (err) {
      console.warn('ignoring malformed prefs cookie:', err.message);
    }
  }
  next();
}

module.exports = { readPrefs };
