// Single source of truth for syntactic & cross-field rules.
// Loaded directly by both browser (<script type="module">) and Node.js server to prevent schema drift.

export const SCHEMA_VERSION = '1.0';

export const ALLOWED_FIELDS = new Set([
  'username',
  'email',
  'password',
  'confirmPassword',
  'birthDate',
]);

// Linear-time regexes only (ReDoS-safe on both JS client and Node event loop).
const USERNAME_RE = /^[a-zA-Z0-9_]{3,20}$/;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

const cpLen = (str) => [...str].length;

function pushError(fields, name, code, message) {
  if (!fields[name]) fields[name] = [];
  fields[name].push({ code, message });
}

function isValidIsoDate(str) {
  if (!ISO_DATE_RE.test(str)) return null;
  const [y, m, d] = str.split('-').map(Number);
  if (y < 1900) return null;
  const dt = new Date(Date.UTC(y, m - 1, d));
  if (
    dt.getUTCFullYear() !== y ||
    dt.getUTCMonth() !== m - 1 ||
    dt.getUTCDate() !== d
  ) {
    return null;
  }
  return dt;
}

export function findUnknownFields(payload) {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) return [];
  return Object.keys(payload).filter((k) => !ALLOWED_FIELDS.has(k));
}

export function validateUsernameFormat(raw) {
  if (typeof raw !== 'string') {
    return [{ code: 'INVALID_TYPE', message: 'Username must be text.' }];
  }
  const value = raw.normalize('NFC').trim();
  if (!value) return [{ code: 'REQUIRED', message: 'Username is required.' }];
  if (!USERNAME_RE.test(value)) {
    return [{ code: 'INVALID_FORMAT', message: 'Use 3-20 letters, numbers, or underscores.' }];
  }
  return [];
}

export function validateRegistration(input, now = new Date()) {
  const fields = {};
  const data = input && typeof input === 'object' && !Array.isArray(input) ? input : {};

  // 1. Username
  const usernameErrors = validateUsernameFormat(data.username);
  for (const err of usernameErrors) pushError(fields, 'username', err.code, err.message);
  const username = typeof data.username === 'string' ? data.username.normalize('NFC').trim() : '';

  // 2. Email
  let email = '';
  if (typeof data.email !== 'string') {
    pushError(fields, 'email', 'INVALID_TYPE', 'Email must be text.');
  } else {
    email = data.email.normalize('NFC').trim().toLowerCase();
    if (!email) {
      pushError(fields, 'email', 'REQUIRED', 'Email is required.');
    } else if (email.length > 254 || !EMAIL_RE.test(email)) {
      pushError(fields, 'email', 'INVALID_FORMAT', 'Enter a valid email address.');
    }
  }

  // 3. Password (preserve leading/trailing spaces; validate by Unicode code points)
  let password = '';
  if (typeof data.password !== 'string') {
    pushError(fields, 'password', 'INVALID_TYPE', 'Password must be text.');
  } else {
    password = data.password.normalize('NFC');
    const len = cpLen(password);
    if (len === 0) {
      pushError(fields, 'password', 'REQUIRED', 'Password is required.');
    } else if (len < 8 || len > 128) {
      pushError(fields, 'password', 'OUT_OF_RANGE', 'Password must be 8-128 characters.');
    }
  }

  // 4. Cross-field: confirmPassword === password
  if (typeof data.confirmPassword !== 'string') {
    pushError(fields, 'confirmPassword', 'INVALID_TYPE', 'Password confirmation must be text.');
  } else {
    const confirm = data.confirmPassword.normalize('NFC');
    if (!confirm) {
      pushError(fields, 'confirmPassword', 'REQUIRED', 'Please confirm your password.');
    } else if (password && confirm !== password) {
      pushError(fields, 'confirmPassword', 'MISMATCH', 'Passwords do not match.');
    }
  }

  // 5. Birth date (ISO calendar validity + >= 18 years old in UTC)
  let birthDate = '';
  if (typeof data.birthDate !== 'string') {
    pushError(fields, 'birthDate', 'INVALID_TYPE', 'Birth date must be text (YYYY-MM-DD).');
  } else {
    birthDate = data.birthDate.trim();
    if (!birthDate) {
      pushError(fields, 'birthDate', 'REQUIRED', 'Birth date is required.');
    } else {
      const parsed = isValidIsoDate(birthDate);
      if (!parsed) {
        pushError(fields, 'birthDate', 'INVALID_DATE', 'Enter a valid date (YYYY-MM-DD).');
      } else {
        const cutoff = Date.UTC(
          now.getUTCFullYear() - 18,
          now.getUTCMonth(),
          now.getUTCDate(),
        );
        if (parsed.getTime() > cutoff) {
          pushError(fields, 'birthDate', 'MIN_AGE', 'Must be at least 18 years old.');
        }
      }
    }
  }

  return {
    ok: Object.keys(fields).length === 0,
    fields,
    normalized: { username, email, password, birthDate },
  };
}

