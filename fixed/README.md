# Fixed to-do demo

Remediated counterpart of `../vulnerable`. See `../README.md` and `../VULNERABILITIES.md`.

```bash
npm install
SESSION_SECRET=... JWT_SECRET=... ADMIN_PASSWORD=... npm start   # http://127.0.0.1:3001
```

| Variable | Purpose | If unset |
|---|---|---|
| `SESSION_SECRET` | Signs session cookies | Random per start (sessions end on restart) |
| `JWT_SECRET` | Signs share links | Random per start (links end on restart) |
| `ADMIN_PASSWORD` | Creates an `admin` account on first start with an empty database | No admin account |
| `PORT` | Listen port (always `127.0.0.1`) | 3001 |

The app does not read `.env` files; `.env.example` only lists the names. Values that still start with `change-me`
(the placeholders in `.env.example`) are refused at startup, as are secrets shorter than 16 characters and an
`ADMIN_PASSWORD` shorter than 12. Set `NODE_ENV=production` behind HTTPS to
mark the session cookie `Secure`.
