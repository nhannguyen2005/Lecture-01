import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 32).toString('hex');
  return `${salt}:${hash}`;
}

export function createDb(dbPath = ':memory:') {
  if (dbPath !== ':memory:') {
    fs.mkdirSync(path.dirname(dbPath), { recursive: true });
  }

  const db = new DatabaseSync(dbPath);
  if (dbPath !== ':memory:') {
    db.exec('PRAGMA journal_mode = WAL;');
  }
  db.exec('PRAGMA busy_timeout = 3000;');
  db.exec('PRAGMA foreign_keys = ON;');

  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      username TEXT NOT NULL,
      username_lower TEXT NOT NULL UNIQUE,
      email TEXT NOT NULL UNIQUE,
      birth_date TEXT NOT NULL,
      password_hash TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS idempotency_keys (
      key TEXT PRIMARY KEY,
      body_hash TEXT NOT NULL,
      status INTEGER NOT NULL,
      response_json TEXT NOT NULL,
      expires_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS rate_limits (
      client_key TEXT PRIMARY KEY,
      count INTEGER NOT NULL,
      reset_at INTEGER NOT NULL
    );
  `);

  const seedStmt = db.prepare(`
    INSERT OR IGNORE INTO users (id, username, username_lower, email, birth_date, password_hash, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?)
  `);
  const seededAt = '2026-01-01T00:00:00.000Z';
  seedStmt.run('usr_seed_1', 'alice', 'alice', 'alice@example.com', '1998-04-10', hashPassword('seed-alice-pass'), seededAt);
  seedStmt.run('usr_seed_2', 'admin', 'admin', 'admin@example.com', '1995-01-15', hashPassword('seed-admin-pass'), seededAt);

  const hasUsernameStmt = db.prepare('SELECT 1 FROM users WHERE username_lower = ? LIMIT 1');
  const insertUserStmt = db.prepare(`
    INSERT INTO users (id, username, username_lower, email, birth_date, password_hash, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?)
  `);
  const listPublicUsersStmt = db.prepare(`
    SELECT id, username, created_at AS createdAt
    FROM users
    ORDER BY created_at DESC, id DESC
    LIMIT 50
  `);

  const getIdemStmt = db.prepare('SELECT body_hash, status, response_json, expires_at FROM idempotency_keys WHERE key = ?');
  const deleteIdemStmt = db.prepare('DELETE FROM idempotency_keys WHERE key = ?');
  const purgeIdemStmt = db.prepare('DELETE FROM idempotency_keys WHERE expires_at <= ?');
  const upsertIdemStmt = db.prepare(`
    INSERT OR REPLACE INTO idempotency_keys (key, body_hash, status, response_json, expires_at)
    VALUES (?, ?, ?, ?, ?)
  `);

  const getRateStmt = db.prepare('SELECT count, reset_at FROM rate_limits WHERE client_key = ?');
  const upsertRateStmt = db.prepare(`
    INSERT OR REPLACE INTO rate_limits (client_key, count, reset_at)
    VALUES (?, ?, ?)
  `);
  const purgeRateStmt = db.prepare('DELETE FROM rate_limits WHERE reset_at <= ?');

  return {
    isUsernameTaken(username) {
      return Boolean(hasUsernameStmt.get(username.toLowerCase()));
    },

    // Atomic insert guarded by SQLite UNIQUE(username_lower) and UNIQUE(email) constraints
    insertUser({ username, email, birthDate, password }) {
      const id = `usr_${crypto.randomBytes(6).toString('hex')}`;
      const createdAt = new Date().toISOString();
      const passwordHash = hashPassword(password);
      try {
        insertUserStmt.run(id, username, username.toLowerCase(), email, birthDate, passwordHash, createdAt);
        return { ok: true, user: { id, username, createdAt } };
      } catch (err) {
        const msg = String(err?.message || '');
        if (msg.includes('users.username_lower')) {
          return { ok: false, conflict: 'username' };
        }
        if (msg.includes('users.email')) {
          return { ok: false, conflict: 'email' };
        }
        throw err;
      }
    },

    listPublicUsers() {
      return listPublicUsersStmt.all();
    },

    getIdempotency(key, now = Date.now()) {
      const row = getIdemStmt.get(key);
      if (!row) return null;
      if (row.expires_at <= now) {
        deleteIdemStmt.run(key);
        return null;
      }
      return {
        bodyHash: row.body_hash,
        status: row.status,
        response: JSON.parse(row.response_json),
      };
    },

    saveIdempotency(key, bodyHash, status, response, ttlMs = 24 * 60 * 60 * 1000, now = Date.now()) {
      purgeIdemStmt.run(now);
      upsertIdemStmt.run(key, bodyHash, status, JSON.stringify(response), now + ttlMs);
    },

    consumeRateLimit(clientKey, limit, windowMs, now = Date.now()) {
      db.exec('BEGIN IMMEDIATE');
      try {
        purgeRateStmt.run(now);
        const row = getRateStmt.get(clientKey);
        if (!row || now >= row.reset_at) {
          upsertRateStmt.run(clientKey, 1, now + windowMs);
          db.exec('COMMIT');
          return { allowed: true, remaining: limit - 1 };
        }
        if (row.count >= limit) {
          const retryAfter = Math.max(1, Math.ceil((row.reset_at - now) / 1000));
          db.exec('COMMIT');
          return { allowed: false, retryAfter };
        }
        upsertRateStmt.run(clientKey, row.count + 1, row.reset_at);
        db.exec('COMMIT');
        return { allowed: true, remaining: limit - (row.count + 1) };
      } catch (err) {
        db.exec('ROLLBACK');
        throw err;
      }
    },

    close() {
      db.close();
    },
  };
}

