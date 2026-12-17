# Intentionally vulnerable to-do demo

> **WARNING:** `vulnerable/` is deliberately insecure. Never deploy it and never reuse its patterns. All
> credentials in it are fake.
>
> It binds `127.0.0.1`, but that is **not** a complete safeguard: any web page open in your browser can send
> requests to `127.0.0.1:3000`, and the app has SQL injection (no account needed), OS command injection and no CSRF
> protection, so a malicious page could reach code execution on your machine. Only run it while you are demoing,
> stop it afterwards, and use a separate browser profile that you do not use for anything else.

A small Node/Express + SQLite to-do app for demonstrating static analysis (SAST) and software composition
analysis (SCA) scanners. It exists in two copies:

| Directory | What it is | Port |
|---|---|---|
| `vulnerable/` | The app with planted flaws (injection, IDOR, CSRF, weak sessions, hardcoded secrets, untrusted data, vulnerable direct and transitive dependencies) | 3000 |
| `fixed/` | Same app, every flaw remediated | 3001 |

`VULNERABILITIES.md` lists each planted flaw with its CWE, exact file and line, expected scanner type (SAST or SCA)
and where `fixed/` remediates it. Use it to score a scanner as found / missed.

## Setup

```bash
asdf install nodejs 18.20.8        # version pinned in .tool-versions
(cd vulnerable && npm install)
(cd fixed && npm install)
```

## Run

```bash
cd vulnerable && npm start         # http://127.0.0.1:3000
cd fixed && npm start              # http://127.0.0.1:3001
```

`vulnerable/` sets its session cookie with `SameSite=None` and no `Secure` flag (a planted flaw). Chrome rejects such
cookies, so logging in over plain HTTP may not persist there; use Firefox or Safari for live demos of `vulnerable/`
(not verified here: this was built and tested without a browser).

Seeded accounts in `vulnerable/`: `admin` / `admin123`, `alice` / `password1`, `bob` / `hunter2`.
`fixed/` seeds nothing: register an account. To get an admin there, export `ADMIN_PASSWORD` before starting
(see `fixed/README.md`).

## Test

```bash
npm test                           # from this directory, after installing both apps
```

The suite starts each app on an ephemeral port and checks that every planted flaw is exploitable in
`vulnerable/` and blocked in `fixed/`, and that `VULNERABILITIES.md` still points at real code.

## Scan

Scan `vulnerable/` and `fixed/` as two separate targets. Exclude `node_modules/` and `data/` from any archive;
SCA tools read `package.json` and the committed `package-lock.json`. To see what the remediation changed:

```bash
diff -ru -x node_modules -x data vulnerable fixed
```

Expect `fixed/` to still show SCA findings from `sqlite3`'s build tooling (`node-gyp` → `tar`, ...); the latest
5.x release has no fix for them.
