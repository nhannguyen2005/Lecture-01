-- Sample SQLite schema & seed data reference for Client-Server Form-Validation Split Demo
-- Note: `db.js` executes this schema and seeds `alice` & `admin` automatically on startup
-- using salted `crypto.scryptSync` password hashes.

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

-- Seeded accounts created automatically by db.js (passwords hashed with scrypt + random 16-byte salt):
--   1) id = 'usr_seed_1', username = 'alice', email = 'alice@example.com', birth_date = '1998-04-10'
--   2) id = 'usr_seed_2', username = 'admin', email = 'admin@example.com', birth_date = '1995-01-15'
