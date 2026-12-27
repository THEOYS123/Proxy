import crypto from 'node:crypto';

const SCRYPT_KEYLEN = 64;
const SESSION_TTL_MS = 12 * 60 * 60 * 1000;
const MAX_SESSIONS = 100;

export function hashPassword(plain: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(plain, salt, SCRYPT_KEYLEN).toString('hex');
  return `scrypt:${salt}:${derived}`;
}

export function isValidScryptHash(storedHash: string | null | undefined): boolean {
  if (!storedHash || typeof storedHash !== 'string') return false;
  const parts = storedHash.split(':');
  if (parts.length !== 3 || parts[0] !== 'scrypt') return false;
  const [, salt, hexKey] = parts;
  if (!salt || salt.length < 8 || /\s/.test(salt)) return false;
  if (!hexKey || hexKey.length !== SCRYPT_KEYLEN * 2 || !/^[0-9a-f]+$/i.test(hexKey)) return false;
  return true;
}

export function verifyPasswordHash(plain: string, storedHash: string): boolean {
  if (!plain || !isValidScryptHash(storedHash)) return false;
  const [, salt, hexKey] = storedHash.split(':');
  try {
    const derived = crypto.scryptSync(plain, salt, SCRYPT_KEYLEN);
    const expected = Buffer.from(hexKey, 'hex');
    if (derived.length !== expected.length) return false;
    return crypto.timingSafeEqual(derived, expected);
  } catch {
    return false;
  }
}

export function safeCompareStrings(a: string, b: string): boolean {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const digestA = crypto.createHash('sha256').update(a).digest();
  const digestB = crypto.createHash('sha256').update(b).digest();
  return crypto.timingSafeEqual(digestA, digestB);
}

interface SessionRecord {
  token: string;
  role: 'admin';
  createdAt: number;
  expiresAt: number;
  lastSeenAt: number;
}

export class SessionStore {
  private sessions = new Map<string, SessionRecord>();

  createSession(): { token: string; expiresAt: number } {
    this.pruneExpired();
    if (this.sessions.size >= MAX_SESSIONS) {
      const oldestKey = this.sessions.keys().next().value;
      if (oldestKey) this.sessions.delete(oldestKey);
    }
    const token = crypto.randomBytes(32).toString('hex');
    const now = Date.now();
    const expiresAt = now + SESSION_TTL_MS;
    this.sessions.set(token, {
      token,
      role: 'admin',
      createdAt: now,
      expiresAt,
      lastSeenAt: now,
    });
    return { token, expiresAt };
  }

  validateToken(token: string | undefined): boolean {
    if (!token) return false;
    const record = this.sessions.get(token);
    if (!record) return false;
    const now = Date.now();
    if (now > record.expiresAt) {
      this.sessions.delete(token);
      return false;
    }
    record.lastSeenAt = now;
    return true;
  }

  revokeToken(token: string | undefined): void {
    if (token) this.sessions.delete(token);
  }

  revokeAll(): void {
    this.sessions.clear();
  }

  pruneExpired(): void {
    const now = Date.now();
    for (const [key, rec] of this.sessions.entries()) {
      if (now > rec.expiresAt) this.sessions.delete(key);
    }
  }
}

export function extractBearerToken(authHeader: string | undefined): string | undefined {
  if (!authHeader) return undefined;
  const match = /^Bearer\s+([a-f0-9]{32,128})$/i.exec(authHeader.trim());
  return match?.[1];
}

export function redactSecret(value: string | undefined): string {
  if (!value) return 'Not configured';
  if (value.length <= 4) return '••••';
  return `${value.slice(0, 2)}${'•'.repeat(Math.min(8, value.length - 4))}${value.slice(-2)}`;
}
