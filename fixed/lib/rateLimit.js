// Remediated counterpart of ../vulnerable

// Limits failed logins per client IP + username, and per client IP overall.
// An attempt is counted when the request arrives and released again unless it ends in a 401,
// so concurrent bursts cannot slip past the limit before their failures are recorded.
function failedLoginLimiter({ max = 5, ipMax = 30, windowMs = 60000 } = {}) {
  const attempts = new Map();

  const live = (key, now) => {
    const tokens = (attempts.get(key) || []).filter((token) => now - token.t < windowMs);
    if (tokens.length) attempts.set(key, tokens);
    else attempts.delete(key);
    return tokens;
  };

  const sweep = (now) => {
    if (attempts.size > 1000) for (const key of [...attempts.keys()]) live(key, now);
  };

  return function limiter(req, res, next) {
    const now = Date.now();
    sweep(now);
    const userKey = `user|${req.ip}|${String((req.body && req.body.username) || '').toLowerCase()}`;
    const ipKey = `ip|${req.ip}`;
    const userTokens = live(userKey, now);
    const ipTokens = live(ipKey, now);
    if (userTokens.length >= max || ipTokens.length >= ipMax) {
      return res.status(429).render('error', { status: 429, message: 'Too many failed logins, try again later' });
    }
    const token = { t: now };
    attempts.set(userKey, [...userTokens, token]);
    attempts.set(ipKey, [...ipTokens, token]);
    res.on('finish', () => {
      if (res.statusCode === 401) return;
      for (const key of [userKey, ipKey]) {
        const rest = (attempts.get(key) || []).filter((t) => t !== token);
        if (rest.length) attempts.set(key, rest);
        else attempts.delete(key);
      }
    });
    return next();
  };
}

module.exports = { failedLoginLimiter };
