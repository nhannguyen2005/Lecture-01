import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import { performance } from 'node:perf_hooks';
import { createAppServer } from './server.js';
import { validateRegistration } from './shared/rules.js';

const VALID_PAYLOAD = {
  username: 'nhan_dev',
  email: 'nhan@example.com',
  password: 'strong-password-123',
  confirmPassword: 'strong-password-123',
  birthDate: '2000-05-12',
};

async function startServer(opts = {}) {
  const server = createAppServer({ dbPath: ':memory:', ...opts });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  return { server, baseUrl: `http://127.0.0.1:${port}` };
}

async function fetchCsrf(baseUrl) {
  const res = await fetch(`${baseUrl}/`);
  assert.equal(res.status, 200);
  const setCookie = res.headers.get('set-cookie') || '';
  const match = setCookie.match(/csrf_token=([^;]+)/);
  assert.ok(match, 'Expected csrf_token cookie');
  const html = await res.text();
  assert.ok(html.includes(match[1]), 'Expected CSRF token injected in HTML');
  assert.ok(!html.includes('__CSRF_TOKEN__'), 'No unreplaced CSRF placeholder');
  assert.ok(!html.includes('__WAN_DELAY_MS__'), 'No unreplaced WAN delay placeholder');
  assert.ok(!html.includes('__SCHEMA_VERSION__'), 'No unreplaced schema version placeholder');
  assert.ok(!html.includes('__NOJS_BANNER__'), 'No unreplaced banner placeholder');
  return { token: match[1], cookie: `csrf_token=${match[1]}` };
}

describe('Shared validation rules (client + server)', () => {
  it('accepts valid input and normalizes email/username', () => {
    const res = validateRegistration(
      { ...VALID_PAYLOAD, username: '  nhan_dev  ', email: '  NHAN@Example.COM ' },
      new Date('2026-06-01T00:00:00Z'),
    );
    assert.equal(res.ok, true);
    assert.equal(res.normalized.username, 'nhan_dev');
    assert.equal(res.normalized.email, 'nhan@example.com');
  });

  it('catches syntax, cross-field, calendar date, underage, Unicode, and type tampering', () => {
    const bad = validateRegistration(
      {
        username: '!',
        email: 'bad-email',
        password: '123',
        confirmPassword: '456',
        birthDate: '2020-02-31',
      },
      new Date('2026-06-01T00:00:00Z'),
    );
    assert.equal(bad.ok, false);
    assert.equal(bad.fields.username[0].code, 'INVALID_FORMAT');
    assert.equal(bad.fields.email[0].code, 'INVALID_FORMAT');
    assert.equal(bad.fields.password[0].code, 'OUT_OF_RANGE');
    assert.equal(bad.fields.confirmPassword[0].code, 'MISMATCH');
    assert.equal(bad.fields.birthDate[0].code, 'INVALID_DATE');

    const underage = validateRegistration(
      { ...VALID_PAYLOAD, birthDate: '2012-01-01' },
      new Date('2026-06-01T00:00:00Z'),
    );
    assert.equal(underage.fields.birthDate[0].code, 'MIN_AGE');

    const emojiPw = '😀'.repeat(7);
    const unicodeCheck = validateRegistration({
      ...VALID_PAYLOAD,
      password: emojiPw,
      confirmPassword: emojiPw,
    });
    assert.equal(unicodeCheck.fields.password[0].code, 'OUT_OF_RANGE');

    const nonString = validateRegistration({ ...VALID_PAYLOAD, username: { $ne: '' } });
    assert.equal(nonString.fields.username[0].code, 'INVALID_TYPE');
  });
  it('validates public/index.html inline ESM script syntax and DOM element IDs', () => {
    const html = fs.readFileSync(path.join(process.cwd(), 'public', 'index.html'), 'utf8');
    const match = html.match(/<script type="module">([\s\S]*?)<\/script>/);
    assert.ok(match, 'Expected inline <script type="module">');
    execFileSync(process.execPath, ['--input-type=module', '--check'], { input: match[1] });

    const renderedHtml = html.replace('__NOJS_BANNER__', '<div id="banner"></div>');
    const idRefs = [...match[1].matchAll(/getElementById\('([^']+)'\)/g)].map((m) => m[1]);
    assert.ok(idRefs.length > 0);
    for (const id of idRefs) {
      assert.ok(renderedHtml.includes(`id="${id}"`), `Missing DOM element id="${id}" in public/index.html`);
    }
  });
});

describe('HTTP split architecture & trust-boundary enforcement', () => {
  let server;
  let baseUrl;
  let csrf;

  before(async () => {
    ({ server, baseUrl } = await startServer({ wanDelayMs: 0, rateLimitMax: 100 }));
    csrf = await fetchCsrf(baseUrl);
  });

  after(() => new Promise((resolve) => server.close(resolve)));

  const postReg = (body, extraHeaders = {}) =>
    fetch(`${baseUrl}/api/v1/registrations`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Cookie: csrf.cookie,
        'X-CSRF-Token': csrf.token,
        ...extraHeaders,
      },
      body: typeof body === 'string' ? body : JSON.stringify(body),
    });

  it('caches /shared/rules.js with ETag and responds 304 on repeat visits', async () => {
    const first = await fetch(`${baseUrl}/shared/rules.js`);
    assert.equal(first.status, 200);
    const etag = first.headers.get('etag');
    assert.ok(etag);
    assert.match(first.headers.get('cache-control') || '', /max-age=3600/);

    const second = await fetch(`${baseUrl}/shared/rules.js`, {
      headers: { 'If-None-Match': etag },
    });
    assert.equal(second.status, 304);
  });

  it('serves async username availability pre-check', async () => {
    const taken = await fetch(`${baseUrl}/api/v1/usernames/availability?value=alice`);
    assert.equal(taken.status, 200);
    assert.deepEqual(await taken.json(), { available: false });

    const free = await fetch(`${baseUrl}/api/v1/usernames/availability?value=brand_new`);
    assert.equal(free.status, 200);
    assert.deepEqual(await free.json(), { available: true });

    const bad = await fetch(`${baseUrl}/api/v1/usernames/availability?value=!`);
    assert.equal(bad.status, 422);
  });

  it('rejects client tampering: invalid fields (422) and mass assignment (400)', async () => {
    const invalid = await postReg({
      username: '!',
      email: 'nope',
      password: '123',
      confirmPassword: '456',
      birthDate: '2020-02-31',
    });
    assert.equal(invalid.status, 422);
    const invalidJson = await invalid.json();
    assert.equal(invalidJson.error, 'VALIDATION_FAILED');
    assert.ok(invalidJson.fields.username && invalidJson.fields.birthDate);

    const massAssign = await postReg({ ...VALID_PAYLOAD, role: 'admin' });
    assert.equal(massAssign.status, 400);
    const maJson = await massAssign.json();
    assert.equal(maJson.error, 'UNKNOWN_FIELDS');
    assert.deepEqual(maJson.unknownFields, ['role']);
  });

  it('enforces CSRF, Origin, Content-Type, JSON, and max body size boundaries', async () => {
    const noCsrf = await fetch(`${baseUrl}/api/v1/registrations`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(VALID_PAYLOAD),
    });
    assert.equal(noCsrf.status, 403);

    const badOrigin = await postReg(VALID_PAYLOAD, { Origin: 'https://evil.example' });
    assert.equal(badOrigin.status, 403);

    const badType = await postReg(VALID_PAYLOAD, { 'Content-Type': 'text/plain' });
    assert.equal(badType.status, 400);

    const badJson = await postReg('{not valid json');
    assert.equal(badJson.status, 400);

    const huge = await postReg(JSON.stringify({ ...VALID_PAYLOAD, username: 'a'.repeat(9000) }));
    assert.equal(huge.status, 413);
  });

  it('handles happy path, idempotent replay, key mismatch, uniqueness, and debug privacy', async () => {
    const idemKey = 'idem-test-001';
    const created = await postReg(VALID_PAYLOAD, { 'Idempotency-Key': idemKey });
    assert.equal(created.status, 201);
    const createdJson = await created.json();
    assert.equal(createdJson.status, 'created');
    assert.equal(createdJson.username, 'nhan_dev');

    const replay = await postReg(VALID_PAYLOAD, { 'Idempotency-Key': idemKey });
    assert.equal(replay.status, 201);
    assert.equal(replay.headers.get('x-idempotent-replay'), 'true');
    assert.equal((await replay.json()).id, createdJson.id);

    const mismatch = await postReg(
      { ...VALID_PAYLOAD, username: 'other_user' },
      { 'Idempotency-Key': idemKey },
    );
    assert.equal(mismatch.status, 409);
    assert.equal((await mismatch.json()).error, 'IDEMPOTENCY_MISMATCH');

    const dupUser = await postReg(
      { ...VALID_PAYLOAD, email: 'another@example.com' },
      { 'Idempotency-Key': 'idem-test-002' },
    );
    assert.equal(dupUser.status, 409);
    assert.equal((await dupUser.json()).fields.username[0].code, 'ALREADY_TAKEN');

    const dupEmail = await postReg(
      { ...VALID_PAYLOAD, username: 'different_user' },
      { 'Idempotency-Key': 'idem-test-003' },
    );
    assert.equal(dupEmail.status, 409);
    const dupEmailJson = await dupEmail.json();
    assert.equal(dupEmailJson.error, 'REGISTRATION_CONFLICT');
    assert.equal(dupEmailJson.fields, undefined);

    // Debug endpoint exposes public metadata only (never email or password hash)
    const dbg = await fetch(`${baseUrl}/api/v1/debug/users`);
    assert.equal(dbg.status, 200);
    const dbgJson = await dbg.json();
    assert.ok(dbgJson.users.some((u) => u.username === 'nhan_dev'));
    for (const u of dbgJson.users) {
      assert.equal(u.email, undefined);
      assert.equal(u.passwordHash, undefined);
      assert.equal(u.password_hash, undefined);
    }
  });

  it('prevents TOCTOU race conditions via SQLite UNIQUE constraint under concurrent submits', async () => {
    const base = {
      username: 'race_winner',
      password: 'strong-password-123',
      confirmPassword: 'strong-password-123',
      birthDate: '1999-03-03',
    };
    const [r1, r2] = await Promise.all([
      postReg({ ...base, email: 'race1@example.com' }, { 'Idempotency-Key': 'race-key-1' }),
      postReg({ ...base, email: 'race2@example.com' }, { 'Idempotency-Key': 'race-key-2' }),
    ]);
    const statuses = [r1.status, r2.status].sort((a, b) => a - b);
    assert.deepEqual(statuses, [201, 409]);
  });

  it('detects stale client schema drift via X-Schema-Version', async () => {
    const res = await postReg(
      { ...VALID_PAYLOAD, username: 'stale_user', email: 'stale@example.com', password: '123', confirmPassword: '123' },
      { 'X-Schema-Version': '0.9' },
    );
    assert.equal(res.status, 422);
    assert.equal(res.headers.get('x-schema-version-current'), '1.0');
    const json = await res.json();
    assert.equal(json.schemaOutdated, true);
  });

  it('supports Progressive Enhancement No-JS form fallback (application/x-www-form-urlencoded)', async () => {
    const badForm = new URLSearchParams({
      _csrf: csrf.token,
      username: '!',
      email: 'bad',
      password: '123',
      confirmPassword: '456',
      birthDate: '2020-02-31',
    });
    const res422 = await fetch(`${baseUrl}/api/v1/registrations`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Cookie: csrf.cookie,
      },
      body: badForm.toString(),
    });
    assert.equal(res422.status, 422);
    assert.match(res422.headers.get('content-type') || '', /text\/html/);
    assert.match(await res422.text(), /No-JS Server Validation/);

    const goodForm = new URLSearchParams({
      _csrf: csrf.token,
      username: 'nojs_user',
      email: 'nojs@example.com',
      password: 'strong-password-123',
      confirmPassword: 'strong-password-123',
      birthDate: '1999-07-07',
    });
    const res201 = await fetch(`${baseUrl}/api/v1/registrations`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Cookie: csrf.cookie,
      },
      body: goodForm.toString(),
    });
    assert.equal(res201.status, 201);
    assert.match(await res201.text(), /Created nojs_user/);
  });
});

describe('SQLite persistence across restarts, rate limiting & WAN latency', () => {
  it('persists users and idempotency keys across server restarts on disk SQLite', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'phantan-db-'));
    const dbFile = path.join(tmpDir, 'study.db');
    try {
      // Boot #1
      const s1 = await startServer({ wanDelayMs: 0, dbPath: dbFile });
      const csrf1 = await fetchCsrf(s1.baseUrl);
      const createRes = await fetch(`${s1.baseUrl}/api/v1/registrations`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Cookie: csrf1.cookie,
          'X-CSRF-Token': csrf1.token,
          'Idempotency-Key': 'persist-key-1',
        },
        body: JSON.stringify({ ...VALID_PAYLOAD, username: 'persisted_u', email: 'persisted@example.com' }),
      });
      assert.equal(createRes.status, 201);
      const created = await createRes.json();
      await new Promise((resolve) => s1.server.close(resolve));

      // Boot #2 on the exact same SQLite file
      const s2 = await startServer({ wanDelayMs: 0, dbPath: dbFile });
      try {
        const csrf2 = await fetchCsrf(s2.baseUrl);
        const avail = await fetch(`${s2.baseUrl}/api/v1/usernames/availability?value=persisted_u`);
        assert.deepEqual(await avail.json(), { available: false });

        const replay = await fetch(`${s2.baseUrl}/api/v1/registrations`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Cookie: csrf2.cookie,
            'X-CSRF-Token': csrf2.token,
            'Idempotency-Key': 'persist-key-1',
          },
          body: JSON.stringify({ ...VALID_PAYLOAD, username: 'persisted_u', email: 'persisted@example.com' }),
        });
        assert.equal(replay.status, 201);
        assert.equal(replay.headers.get('x-idempotent-replay'), 'true');
        assert.equal((await replay.json()).id, created.id);
      } finally {
        await new Promise((resolve) => s2.server.close(resolve));
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('returns 429 with Retry-After when SQLite rate limit is exceeded', async () => {
    const { server, baseUrl } = await startServer({ wanDelayMs: 0, rateLimitMax: 2 });
    try {
      assert.equal((await fetch(`${baseUrl}/api/v1/usernames/availability?value=alice`)).status, 200);
      assert.equal((await fetch(`${baseUrl}/api/v1/usernames/availability?value=alice`)).status, 200);
      const third = await fetch(`${baseUrl}/api/v1/usernames/availability?value=alice`);
      assert.equal(third.status, 429);
      assert.ok(Number(third.headers.get('retry-after')) >= 1);
    } finally {
      await new Promise((resolve) => server.close(resolve));
    }
  });

  it('demonstrates local validation (<5ms) vs simulated WAN RTT (>=50ms via header)', async () => {
    const { server, baseUrl } = await startServer({ wanDelayMs: 0, rateLimitMax: 10 });
    try {
      const tLocal0 = performance.now();
      const localRes = validateRegistration({ ...VALID_PAYLOAD, email: 'bad' });
      const localMs = performance.now() - tLocal0;
      assert.equal(localRes.ok, false);
      assert.ok(localMs < 5, `Expected local validation <5ms, got ${localMs}ms`);

      const tWan0 = performance.now();
      const wanRes = await fetch(`${baseUrl}/api/v1/usernames/availability?value=alice`, {
        headers: { 'X-Sim-Wan-Delay': '60' },
      });
      const wanMs = performance.now() - tWan0;
      assert.equal(wanRes.status, 200);
      assert.ok(wanMs >= 50, `Expected simulated WAN RTT >=50ms, got ${wanMs}ms`);
    } finally {
      await new Promise((resolve) => server.close(resolve));
    }
  });
});
