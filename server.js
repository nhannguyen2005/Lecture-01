import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createDb } from './db.js';
import {
  SCHEMA_VERSION,
  findUnknownFields,
  validateRegistration,
  validateUsernameFormat,
} from './shared/rules.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const INDEX_HTML_PATH = path.join(__dirname, 'public', 'index.html');
const RULES_JS_PATH = path.join(__dirname, 'shared', 'rules.js');
const DEFAULT_DB_PATH = path.join(__dirname, 'data', 'app.db');

const MAX_BODY_BYTES = 8 * 1024;
const RATE_WINDOW_MS = 60_000;
const MAX_SIM_WAN_DELAY_MS = 1500;

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function escapeHtml(str) {
  return String(str)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function parseCookies(header = '') {
  const out = {};
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    if (k) out[k] = v;
  }
  return out;
}

function safeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  return bufA.length === bufB.length && crypto.timingSafeEqual(bufA, bufB);
}

function sendJson(res, status, payload, extraHeaders = {}) {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.end(JSON.stringify(payload));
}

function readRawBody(req, maxBytes) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let settled = false;

    req.on('data', (chunk) => {
      if (settled) return;
      total += chunk.length;
      if (total > maxBytes) {
        settled = true;
        reject({ status: 413, code: 'PAYLOAD_TOO_LARGE', message: `Body exceeds ${maxBytes} bytes.` });
        req.resume();
        return;
      }
      chunks.push(chunk);
    });

    req.on('end', () => {
      if (settled) return;
      settled = true;
      resolve(Buffer.concat(chunks).toString('utf8'));
    });

    req.on('error', () => {
      if (settled) return;
      settled = true;
      reject({ status: 400, code: 'READ_ERROR', message: 'Failed to read request body.' });
    });
  });
}

function parseBodyByType(rawText, contentType) {
  const ct = contentType.toLowerCase();
  if (ct.startsWith('application/json')) {
    try {
      const parsed = JSON.parse(rawText);
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error('not-object');
      }
      return { kind: 'json', body: parsed };
    } catch {
      throw { status: 400, code: 'INVALID_JSON', message: 'Malformed JSON object.' };
    }
  }
  if (ct.startsWith('application/x-www-form-urlencoded')) {
    const params = new URLSearchParams(rawText);
    const body = {};
    for (const [k, v] of params.entries()) body[k] = v;
    return { kind: 'form', body };
  }
  throw { status: 400, code: 'INVALID_CONTENT_TYPE', message: 'Expected application/json or form submission.' };
}

export function createAppServer({
  wanDelayMs = Number(process.env.WAN_DELAY_MS ?? 250),
  rateLimitMax = Number(process.env.RATE_LIMIT_MAX ?? 60),
  dbPath = process.env.DB_PATH || DEFAULT_DB_PATH,
  idempotencyTtlMs = 24 * 60 * 60 * 1000,
} = {}) {
  const db = createDb(dbPath);
  const rulesSource = fs.readFileSync(RULES_JS_PATH, 'utf8');
  const rulesEtag = `"${crypto.createHash('sha256').update(rulesSource).digest('hex').slice(0, 16)}"`;
  const indexTemplate = fs.readFileSync(INDEX_HTML_PATH, 'utf8');

  function renderHtmlPage(csrfToken, noJsNotice = null) {
    let bannerHtml = '';
    if (noJsNotice) {
      const cls = noJsNotice.type === 'ok' ? 'ok' : 'err';
      bannerHtml = `<div id="banner" class="${cls}" role="alert" aria-live="polite">${escapeHtml(noJsNotice.text)}</div>`;
    } else {
      bannerHtml = '<div id="banner" role="alert" aria-live="polite"></div>';
    }
    return indexTemplate
      .replaceAll('__CSRF_TOKEN__', csrfToken)
      .replaceAll('__WAN_DELAY_MS__', String(wanDelayMs))
      .replaceAll('__SCHEMA_VERSION__', SCHEMA_VERSION)
      .replace('__NOJS_BANNER__', bannerHtml);
  }

  function resolveEffectiveDelay(req) {
    const headerVal = req.headers['x-sim-wan-delay'];
    if (headerVal === undefined) return wanDelayMs;
    const parsed = Number(headerVal);
    if (!Number.isFinite(parsed) || parsed < 0) return wanDelayMs;
    return Math.min(parsed, MAX_SIM_WAN_DELAY_MS);
  }

  function verifyOrigin(req) {
    const origin = req.headers.origin;
    if (!origin) return true;
    try {
      return new URL(origin).host === req.headers.host;
    } catch {
      return false;
    }
  }

  function verifyCsrf(req, formToken = null) {
    if (!verifyOrigin(req)) return false;
    const cookies = parseCookies(req.headers.cookie);
    const provided = req.headers['x-csrf-token'] || formToken;
    return Boolean(cookies.csrf_token) && safeEqual(cookies.csrf_token, provided);
  }

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);

    // 1. HTML Form (Progressive Enhancement + CSRF cookie)
    if (req.method === 'GET' && url.pathname === '/') {
      const cookies = parseCookies(req.headers.cookie);
      const csrfToken = cookies.csrf_token || crypto.randomBytes(24).toString('hex');
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-store',
        'Set-Cookie': `csrf_token=${csrfToken}; Path=/; SameSite=Lax`,
      });
      res.end(renderHtmlPage(csrfToken));
      return;
    }

    // 2. Cacheable Code-on-Demand Validation Module (ETag / 304)
    if (req.method === 'GET' && url.pathname === '/shared/rules.js') {
      if (req.headers['if-none-match'] === rulesEtag) {
        res.writeHead(304, { ETag: rulesEtag, 'Cache-Control': 'public, max-age=3600' });
        res.end();
        return;
      }
      res.writeHead(200, {
        'Content-Type': 'text/javascript; charset=utf-8',
        'Cache-Control': 'public, max-age=3600',
        ETag: rulesEtag,
      });
      res.end(rulesSource);
      return;
    }

    // 3. Study-only SQLite inspector (public metadata only; never exposes email/password_hash)
    if (req.method === 'GET' && url.pathname === '/api/v1/debug/users') {
      const users = db.listPublicUsers();
      sendJson(res, 200, { count: users.length, users });
      return;
    }

    // API endpoints enforce persistent SQLite rate limit and simulated WAN RTT
    if (url.pathname.startsWith('/api/')) {
      const clientKey = req.socket.remoteAddress || 'unknown';
      const rl = db.consumeRateLimit(clientKey, rateLimitMax, RATE_WINDOW_MS);
      if (!rl.allowed) {
        sendJson(
          res,
          429,
          { error: 'RATE_LIMITED', message: 'Too many requests. Slow down.' },
          { 'Retry-After': String(rl.retryAfter) },
        );
        return;
      }
      const delay = resolveEffectiveDelay(req);
      if (delay > 0) await sleep(delay);
    }

    // 4. Optional non-blocking async username pre-check (public username only; anti-enumeration for email)
    if (req.method === 'GET' && url.pathname === '/api/v1/usernames/availability') {
      const value = url.searchParams.get('value') ?? '';
      const errors = validateUsernameFormat(value);
      if (errors.length > 0) {
        sendJson(res, 422, {
          error: 'VALIDATION_FAILED',
          schemaVersion: SCHEMA_VERSION,
          fields: { username: errors },
        });
        return;
      }
      const normalized = value.normalize('NFC').trim();
      sendJson(res, 200, { available: !db.isUsernameTaken(normalized) });
      return;
    }

    // 5. Authoritative Registration Endpoint (Trust Boundary: JSON API + No-JS Form Fallback)
    if (req.method === 'POST' && url.pathname === '/api/v1/registrations') {
      const contentType = req.headers['content-type'] || '';
      let rawText;
      try {
        rawText = await readRawBody(req, MAX_BODY_BYTES);
      } catch (err) {
        sendJson(res, err.status || 400, { error: err.code || 'BAD_REQUEST', message: err.message });
        return;
      }

      let parsed;
      try {
        parsed = parseBodyByType(rawText, contentType);
      } catch (err) {
        sendJson(res, err.status || 400, { error: err.code || 'BAD_REQUEST', message: err.message });
        return;
      }

      const isFormFallback = parsed.kind === 'form';
      const formCsrf = isFormFallback ? parsed.body._csrf : null;
      if (isFormFallback) delete parsed.body._csrf;

      const respond = (status, jsonPayload, extraHeaders = {}, htmlMessage = '') => {
        if (isFormFallback) {
          const cookies = parseCookies(req.headers.cookie);
          const csrfToken = cookies.csrf_token || crypto.randomBytes(24).toString('hex');
          res.writeHead(status, {
            'Content-Type': 'text/html; charset=utf-8',
            'Cache-Control': 'no-store',
            ...extraHeaders,
          });
          res.end(
            renderHtmlPage(csrfToken, {
              type: status === 201 ? 'ok' : 'err',
              text: htmlMessage || jsonPayload.message || `Status ${status}`,
            }),
          );
          return;
        }
        sendJson(res, status, jsonPayload, extraHeaders);
      };

      if (!verifyCsrf(req, formCsrf)) {
        respond(403, { error: 'CSRF_FAILED', message: 'Invalid CSRF token or Origin.' });
        return;
      }

      // Schema drift detection
      const clientSchema = typeof req.headers['x-schema-version'] === 'string'
        ? req.headers['x-schema-version'].trim()
        : '';
      const schemaOutdated = Boolean(clientSchema) && clientSchema !== SCHEMA_VERSION;
      const versionHeaders = { 'X-Schema-Version-Current': SCHEMA_VERSION };
      const attachDrift = (obj) => (schemaOutdated ? { ...obj, schemaOutdated: true } : obj);

      // Persistent Idempotency-Key check (safe WAN retry)
      const idemKey = typeof req.headers['idempotency-key'] === 'string'
        ? req.headers['idempotency-key'].trim()
        : '';
      const bodyHash = crypto.createHash('sha256').update(JSON.stringify(parsed.body)).digest('hex');

      if (idemKey && idemKey.length <= 128) {
        const prev = db.getIdempotency(idemKey);
        if (prev) {
          if (prev.bodyHash !== bodyHash) {
            respond(
              409,
              attachDrift({
                error: 'IDEMPOTENCY_MISMATCH',
                message: 'Idempotency-Key reused with a different payload.',
              }),
              versionHeaders,
            );
            return;
          }
          respond(
            prev.status,
            attachDrift(prev.response),
            { ...versionHeaders, 'X-Idempotent-Replay': 'true' },
            `Replayed registration for ${prev.response.username || ''}`,
          );
          return;
        }
      }

      // Strict allowlist check (blocks Mass Assignment e.g. role: "admin")
      const unknown = findUnknownFields(parsed.body);
      if (unknown.length > 0) {
        respond(
          400,
          attachDrift({
            error: 'UNKNOWN_FIELDS',
            schemaVersion: SCHEMA_VERSION,
            message: `Unexpected fields rejected at trust boundary: ${unknown.join(', ')}`,
            unknownFields: unknown,
          }),
          versionHeaders,
        );
        return;
      }

      // Full server-side re-validation (never trusts client JS)
      const validation = validateRegistration(parsed.body);
      if (!validation.ok) {
        const firstErr = Object.entries(validation.fields)
          .map(([f, list]) => `${f}: ${list[0].message}`)
          .join(' | ');
        respond(
          422,
          attachDrift({
            error: 'VALIDATION_FAILED',
            schemaVersion: SCHEMA_VERSION,
            fields: validation.fields,
          }),
          versionHeaders,
          `[No-JS Server Validation] ${firstErr}`,
        );
        return;
      }

      // Atomic SQLite insert (UNIQUE constraints prevent TOCTOU race conditions)
      const inserted = db.insertUser(validation.normalized);
      if (!inserted.ok) {
        if (inserted.conflict === 'username') {
          const conflictBody = {
            error: 'CONFLICT',
            schemaVersion: SCHEMA_VERSION,
            fields: {
              username: [{ code: 'ALREADY_TAKEN', message: 'Username is already in use.' }],
            },
          };
          if (idemKey) db.saveIdempotency(idemKey, bodyHash, 409, conflictBody, idempotencyTtlMs);
          respond(409, attachDrift(conflictBody), versionHeaders, 'Username is already in use.');
          return;
        }
        // Generic response on duplicate email to prevent account enumeration
        const emailConflict = {
          error: 'REGISTRATION_CONFLICT',
          schemaVersion: SCHEMA_VERSION,
          message: 'Unable to complete registration with the provided credentials.',
        };
        if (idemKey) db.saveIdempotency(idemKey, bodyHash, 409, emailConflict, idempotencyTtlMs);
        respond(409, attachDrift(emailConflict), versionHeaders, emailConflict.message);
        return;
      }

      const createdBody = {
        id: inserted.user.id,
        username: inserted.user.username,
        status: 'created',
        schemaVersion: SCHEMA_VERSION,
      };
      if (idemKey) db.saveIdempotency(idemKey, bodyHash, 201, createdBody, idempotencyTtlMs);
      respond(
        201,
        attachDrift(createdBody),
        versionHeaders,
        `Created ${inserted.user.username} (${inserted.user.id}) via server fallback.`,
      );
      return;
    }

    sendJson(res, 404, { error: 'NOT_FOUND', message: 'Route not found.' });
  });

  server.on('close', () => {
    db.close();
  });

  return server;
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const port = Number(process.env.PORT ?? 3000);
  const wanDelayMs = Number(process.env.WAN_DELAY_MS ?? 250);
  const dbPath = process.env.DB_PATH || DEFAULT_DB_PATH;
  const server = createAppServer({ wanDelayMs, dbPath });
  server.listen(port, '127.0.0.1', () => {
    console.log(`Study Demo running at http://127.0.0.1:${port}`);
    console.log(`SQLite DB: ${dbPath} | Simulated WAN delay: ${wanDelayMs}ms`);
  });
}
