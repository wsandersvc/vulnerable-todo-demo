# Vulnerability catalog

Every flaw deliberately planted in `vulnerable/`, so you can score a scanner as *found* or *missed*.
`fixed/` is the same app with each flaw remediated. Rows are checked by `test/catalog.test.js`:
the file and line must exist and the line must contain the anchor snippet. If you edit
`vulnerable/`, update the line numbers here and run `npm test`.

> The app is intentionally insecure. All credentials are fake (the AWS pair is AWS's documented example).

| ID | Category | CWE | Location | Anchor | Description | Scanner | Fixed copy |
|---|---|---|---|---|---|---|---|
| V-01 | Injection | CWE-89 | `vulnerable/routes/auth.js:35` | `username = '${username}'` | SQL injection in login: username is concatenated into the query (`admin' --` bypasses the password). | SAST | fixed/routes/auth.js (bound parameter) |
| V-02 | Injection | CWE-89 | `vulnerable/routes/todos.js:13` | `title LIKE '%${q}%'` | SQL injection in todo search: `q` is concatenated, so `' OR 1=1 --` returns every user's todos. | SAST | fixed/routes/todos.js (bound parameters, escaped LIKE) |
| V-03 | Injection | CWE-78 | `vulnerable/routes/files.js:27` | `exec(` | OS command injection in export: the `name` query parameter is placed in a shell command line. | SAST | fixed/routes/files.js (name allowlist, zlib instead of a shell) |
| V-04 | Injection | CWE-79 | `vulnerable/views/todos.ejs:10` | `<%- todo.title %>` | Stored XSS: todo titles are rendered unescaped in the list. | SAST | fixed/views/todos.ejs (escaped output) |
| V-05 | Injection | CWE-79 | `vulnerable/views/todos.ejs:7` | `<%- q %>` | Reflected XSS: the search term is echoed unescaped. | SAST | fixed/views/todos.ejs (escaped output) |
| V-06 | Injection | CWE-79 | `vulnerable/views/todo.ejs:3` | `<%- notesHtml %>` | XSS via markdown: notes are rendered with marked 0.7.0 without sanitization (`javascript:` links, raw HTML). | SAST | fixed/lib/markdown.js (escape-first renderer for a safe subset; marked removed). `<%- notesHtml %>` in fixed/views/todo.ejs is sanitized by construction but a scanner may still flag it |
| V-07 | Access control | CWE-639 | `vulnerable/routes/todos.js:37` | `'SELECT * FROM todos WHERE id = ?'` | IDOR (read): any logged-in user can open any todo by id. | SAST | fixed/routes/todos.js (`AND user_id = ?`, 404) |
| V-08 | Access control | CWE-639 | `vulnerable/routes/todos.js:52` | `'UPDATE todos SET title = ?` | IDOR (edit): any logged-in user can edit any todo by id. | SAST | fixed/routes/todos.js (ownership in WHERE) |
| V-09 | Access control | CWE-639 | `vulnerable/routes/todos.js:62` | `'DELETE FROM todos WHERE id = ?'` | IDOR (delete): any logged-in user can delete any todo by id. | SAST | fixed/routes/todos.js (ownership in WHERE) |
| V-10 | Access control | CWE-639 | `vulnerable/routes/share.js:12` | `'SELECT id FROM todos WHERE id = ?'` | IDOR (share): a share link can be minted for any todo id. | SAST | fixed/routes/share.js (ownership check) |
| V-11 | Access control | CWE-285 | `vulnerable/routes/admin.js:7` | `router.get('/admin', requireLogin` | Improper authorization: the admin user list is available to every logged-in user. | SAST | fixed/routes/admin.js (`requireRole('admin')`) |
| V-12 | Access control | CWE-602 | `vulnerable/routes/admin.js:18` | `req.cookies.role !== 'admin'` | Client-side enforcement: admin actions trust a client-editable `role` cookie. | SAST | fixed/routes/auth.js (`requireRole` reads the role from the database) |
| V-13 | Session | CWE-330 | `vulnerable/server.js:40` | `genid:` | Predictable session ids (`sess-<counter>`). | SAST | fixed/server.js (library default random ids) |
| V-14 | Session | CWE-1004 | `vulnerable/server.js:41` | `httpOnly: false` | Session cookie is not HttpOnly, not Secure, and uses SameSite=None. | SAST | fixed/server.js (httpOnly, SameSite=Lax, secure in production) |
| V-15 | Session | CWE-384 | `vulnerable/routes/auth.js:38` | `req.session.userId = user.id` | Session fixation: the session id is not regenerated on login. | SAST | fixed/routes/auth.js (`req.session.regenerate`) |
| V-16 | Session | CWE-613 | `vulnerable/routes/auth.js:47` | `res.clearCookie('sid')` | Logout only clears the cookie; the server-side session stays valid and can be replayed. | SAST | fixed/routes/auth.js (`req.session.destroy`) |
| V-17 | Auth | CWE-327 | `vulnerable/db.js:6` | `createHash('md5')` | Passwords stored as unsalted MD5. | SAST | fixed/db.js (bcryptjs) |
| V-18 | Auth | CWE-307 | `vulnerable/routes/auth.js:32` | `router.post('/login'` | No limit on failed login attempts. | SAST | fixed/lib/rateLimit.js, applied in fixed/routes/auth.js |
| V-19 | CSRF | CWE-352 | `vulnerable/routes/todos.js:21` | `router.post('/todos', requireLogin` | No CSRF token on any state-changing route (together with SameSite=None cookies). | SAST | fixed/lib/csrf.js (session-bound token), mounted in fixed/server.js |
| V-20 | Hardcoded credentials | CWE-798 | `vulnerable/config.js:3` | `sessionSecret:` | Hardcoded session signing secret. | SAST | fixed/config.js (environment or random) |
| V-21 | Hardcoded credentials | CWE-798 | `vulnerable/config.js:4` | `jwtSecret:` | Hardcoded JWT signing secret (also lets anyone forge share links). | SAST | fixed/config.js (environment or random) |
| V-22 | Hardcoded credentials | CWE-798 | `vulnerable/config.js:5` | `adminPassword:` | Hardcoded admin password, used to seed the admin account. | SAST | fixed/config.js (`ADMIN_PASSWORD` environment variable) |
| V-23 | Hardcoded credentials | CWE-798 | `vulnerable/config.js:6` | `awsAccessKeyId:` | Hardcoded AWS access key id (documented AWS example value, not real). | SAST | fixed/config.js (removed) |
| V-24 | Hardcoded credentials | CWE-798 | `vulnerable/config.js:7` | `awsSecretAccessKey:` | Hardcoded AWS secret access key (documented AWS example value, not real). | SAST | fixed/config.js (removed) |
| V-25 | Hardcoded credentials | CWE-798 | `vulnerable/config.js:8` | `dbPassword:` | Hardcoded database key (fake), passed to `PRAGMA key` in `db.js` (honored by SQLCipher builds, ignored by stock SQLite) and logged at startup. | SAST | fixed/config.js (removed) |
| V-26 | Hardcoded credentials | CWE-532 | `vulnerable/server.js:77` | `Using AWS key` | Secrets are written to the startup log. | SAST | fixed/server.js (nothing sensitive is logged) |
| V-27 | Untrusted data | CWE-502 | `vulnerable/lib/prefs.js:9` | `serialize.unserialize` | Unsafe deserialization of the `prefs` cookie with node-serialize (code execution). | SAST | fixed/lib/prefs.js (JSON.parse with a theme allowlist) |
| V-28 | Untrusted data | CWE-22 | `vulnerable/routes/files.js:49` | `path.join(filesDir, String(req.query.name` | Path traversal in file download (`../secret.txt`). | SAST | fixed/routes/files.js (resolved path must stay inside the files directory) |
| V-29 | Untrusted data | CWE-22 | `vulnerable/routes/files.js:15` | `cb(null, file.originalname)` | Uploaded files are stored under the client-supplied name. | SAST | fixed/routes/files.js (random UUID name, extension allowlist, size limit) |
| V-30 | Untrusted data | CWE-601 | `vulnerable/routes/auth.js:30` | `req.query.next` | Open redirect after login. | SAST | fixed/routes/auth.js (`safeNext`) |
| V-31 | Untrusted data | CWE-1321 | `vulnerable/routes/profile.js:28` | `_.merge(settings, req.body)` | Prototype pollution: request body merged into settings with lodash 4.17.10 (`{"constructor":{"prototype":{...}}}`). | SAST | fixed/routes/profile.js (allowlisted fields; lodash removed) |
| V-32 | Untrusted data | CWE-347 | `vulnerable/routes/share.js:25` | `jwt.verify(req.params.token, config.jwtSecret)` | JWT verified without an algorithm allowlist; tokens never expire. | SAST | fixed/routes/share.js (HS256 only, 1 day expiry) |
| V-33 | Misc | CWE-209 | `vulnerable/server.js:64` | `stack: err.stack` | Error pages return stack traces. | SAST | fixed/server.js (generic error page) |
| V-34 | Misc | CWE-693 | `vulnerable/server.js:25` | `const app = express();` | No security headers (no helmet; `X-Powered-By` exposed). | SAST | fixed/server.js (`helmet()`) |
| V-35 | Access control | CWE-639 | `vulnerable/routes/files.js:40` | `'UPDATE todos SET attachment` | IDOR (attachment): any logged-in user can attach a file to any todo by id. | SAST | fixed/routes/files.js (ownership in WHERE, 404) |
| V-36 | Access control | CWE-639 | `vulnerable/routes/files.js:47` | `router.get('/files/download', requireLogin` | Missing authorization on download: any logged-in user can fetch any exported file or attachment by name. | SAST | fixed/routes/files.js (own exports and own todos' attachments only, per-user export names) |
| V-37 | Untrusted data | CWE-434 | `vulnerable/routes/files.js:12` | `const upload = multer({` | Unrestricted upload: any type or size is accepted and served back inline from the app origin (HTML/JS/SVG become stored XSS). | SAST | fixed/routes/files.js (UUID names, extension allowlist, 1 MB limit, `res.download` forces Content-Disposition: attachment) |
| V-38 | Injection | CWE-79 | `vulnerable/views/todo.ejs:2` | `<h1><%- todo.title %></h1>` | Stored XSS: the todo title is rendered unescaped on the detail page. | SAST | fixed/views/todo.ejs (escaped output) |
| V-39 | Injection | CWE-79 | `vulnerable/views/shared.ejs:2` | `<h1><%- todo.title %></h1>` | Stored XSS on the public share page (title), reachable without login. | SAST | fixed/views/shared.ejs (escaped output) |
| V-40 | Injection | CWE-79 | `vulnerable/views/shared.ejs:3` | `<p><%- todo.notes %></p>` | Stored XSS on the public share page (notes), reachable without login. | SAST | fixed/views/shared.ejs (escaped output) |
| V-41 | Injection | CWE-79 | `vulnerable/views/profile.ejs:3` | `<%- settings.bio %>` | Stored XSS: the profile bio is rendered unescaped. | SAST | fixed/views/profile.ejs (escaped output) |
| V-42 | Injection | CWE-79 | `vulnerable/views/error.ejs:3` | `<%- stack %>` | Reflected XSS and information leak: error text and stack trace are rendered unescaped. | SAST | fixed/views/error.ejs (no stack; generic message) |
| V-43 | Injection | CWE-1236 | `vulnerable/routes/files.js:22` | `${t.id},"${String(t.title)` | CSV formula injection: titles beginning with `=`, `+`, `-` or `@` are exported as live spreadsheet formulas. | SAST | fixed/routes/files.js (`csvCell` prefixes a quote) |
| V-44 | Session | CWE-613 | `vulnerable/routes/auth.js:8` | `if (!req.session.userId) return res.redirect` | Sessions are never re-checked against the user table: a deleted user keeps a working session. | SAST | fixed/routes/auth.js (`requireLogin` verifies the user still exists and ends the session) |
| V-45 | Direct dependency | CVE/GHSA | `vulnerable/package.json:13` | `"express": "4.17.1"` | `express` 4.17.1 (direct). GHSA-qw6h-vgh9-j6wx, GHSA-rv95-896h-c2vc. | SCA | fixed/package.json (express 4.22.x) |
| V-46 | Direct dependency | CVE/GHSA | `vulnerable/package.json:12` | `"ejs": "3.1.6"` | `ejs` 3.1.6 (direct). GHSA-phwq-j96m-2c2q (template RCE, CVE-2022-29078), GHSA-ghr5-ch3p-vcr6. | SCA | fixed/package.json (current ejs) |
| V-47 | Direct dependency | CVE/GHSA | `vulnerable/package.json:16` | `"lodash": "4.17.10"` | `lodash` 4.17.10 (direct). GHSA-jf85-cpcp-j695 (prototype pollution), GHSA-35jh-r3h4-6jhm, GHSA-4xc9-xhrj-v574, GHSA-p6mc-m468-83gw. | SCA | fixed/package.json (lodash removed) |
| V-48 | Direct dependency | CVE/GHSA | `vulnerable/package.json:19` | `"node-serialize": "0.0.4"` | `node-serialize` 0.0.4 (direct). GHSA-q4v7-4rhw-9hqm (RCE, CVE-2017-5941); no fixed version exists. | SCA | fixed/package.json (removed) |
| V-49 | Direct dependency | CVE/GHSA | `vulnerable/package.json:15` | `"jsonwebtoken": "8.5.1"` | `jsonwebtoken` 8.5.1 (direct). GHSA-8cf7-32gw-wr33, GHSA-hjrf-2m68-5959, GHSA-qwph-4952-7xr6. | SCA | fixed/package.json (jsonwebtoken 9.x) |
| V-50 | Direct dependency | CVE/GHSA | `vulnerable/package.json:17` | `"marked": "0.7.0"` | `marked` 0.7.0 (direct). GHSA-rrrm-qjm4-v8hf, GHSA-5v2h-r2cx-5xgj (ReDoS). | SCA | fixed/package.json (removed) |
| V-51 | Direct dependency | CVE/GHSA | `vulnerable/package.json:18` | `"multer": "1.4.2"` | `multer` 1.4.2 (direct). GHSA-44fp-w29j-9vj5, GHSA-xf7r-hgr6-v32p, GHSA-v52c-386h-88mc, GHSA-5528-5vmv-3xc2. | SCA | fixed/package.json (multer 2.x) |
| V-52 | Direct dependency | CVE/GHSA | `vulnerable/package.json:11` | `"cookie-parser": "1.4.5"` | `cookie-parser` 1.4.5 (direct). Low severity, inherited from `cookie` 0.4.0. | SCA | fixed/package.json (current cookie-parser) |
| V-53 | Direct dependency | CVE/GHSA | `vulnerable/package.json:14` | `"express-session": "1.17.1"` | `express-session` 1.17.1 (direct). Low severity, inherited from `cookie` 0.4.0. | SCA | fixed/package.json (current express-session) |
| V-54 | Transitive dependency | CVE/GHSA | `vulnerable/package-lock.json:2005` | `"node_modules/qs"` | `qs` 6.7.0 (transitive via express, body-parser). GHSA-hrpp-h998-j3pp, GHSA-6rw7-vpxm-498p, GHSA-4mjr-xmp4-gh2g. | SCA | fixed/package-lock.json (updated parent packages) |
| V-55 | Transitive dependency | CVE/GHSA | `vulnerable/package-lock.json:368` | `"node_modules/body-parser"` | `body-parser` 1.19.0 (transitive via express). GHSA-qwcr-r2fm-qrc7, GHSA-27r3-jxmh-p828. | SCA | fixed/package-lock.json (updated parent packages) |
| V-56 | Transitive dependency | CVE/GHSA | `vulnerable/package-lock.json:1912` | `"node_modules/path-to-regexp"` | `path-to-regexp` 0.1.7 (transitive via express). GHSA-9wv6-86v2-598j (ReDoS), GHSA-rhx6-c78j-4q9w, GHSA-37ch-88jc-xwx2. | SCA | fixed/package-lock.json (updated parent packages) |
| V-57 | Transitive dependency | CVE/GHSA | `vulnerable/package-lock.json:607` | `"node_modules/cookie"` | `cookie` 0.4.0 (transitive via express, express-session, cookie-parser). GHSA-pxg6-pf52-xh8x. | SCA | fixed/package-lock.json (updated parent packages) |
| V-58 | Transitive dependency | CVE/GHSA | `vulnerable/package-lock.json:705` | `"node_modules/dicer"` | `dicer` 0.2.5 (transitive via multer → busboy 0.2.x). GHSA-wm7h-9275-46v2 (crash on crafted multipart, unfixable in dicer). | SCA | fixed/package-lock.json (updated parent packages) |
| V-59 | Transitive dependency | CVE/GHSA | `vulnerable/package-lock.json:2395` | `"node_modules/tar"` | `tar` 6.2.1 (transitive via sqlite3 → node-gyp / @mapbox/node-pre-gyp (build tooling; present in BOTH apps)). Advisory reported by `npm audit`; no sqlite3 5.x release avoids it. | SCA | fixed/package-lock.json (updated parent packages) |

## Notes for scoring

- **SAST rows** are code findings; **SCA rows** come from `package.json` / `package-lock.json`.
- `fixed/` is not zero-finding for SCA: `sqlite3` 5.1.7 (latest 5.x) pulls in build tooling
  (`node-gyp` → `tar`, `glob`, ...) with advisories, in both apps. Expect those in a scan of `fixed/` too.
- `test/flaws.test.js` proves the behavioral flaws are exploitable in `vulnerable/` and blocked in `fixed/` (injection, XSS,
  IDOR, session, CSRF, open redirect, deserialization, path traversal, pollution, rate limiting, error and header handling).
  Static flaws (hardcoded secrets, MD5, secret logging, JWT secret strength, uploaded-name handling, dependency versions) are
  only checked for location by `test/catalog.test.js`.
- Prototype pollution only triggers on lodash 4.17.10 when the request body is merged in its own `_.merge` call.
