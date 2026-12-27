import test from 'node:test';
import assert from 'node:assert/strict';
import { hashPassword, safeCompareStrings, SessionStore, verifyPasswordHash } from '../security/auth';
import { SecurityRateLimiter } from '../security/rateLimiter';

test('hashes and verifies passwords with scrypt', () => {
  const hash = hashPassword('super-strong-password-123');
  assert.ok(hash.startsWith('scrypt:'));
  assert.equal(verifyPasswordHash('super-strong-password-123', hash), true);
  assert.equal(verifyPasswordHash('wrong-password', hash), false);
});

test('safeCompareStrings handles equal and unequal strings', () => {
  assert.equal(safeCompareStrings('alpha', 'alpha'), true);
  assert.equal(safeCompareStrings('alpha', 'beta'), false);
  assert.equal(safeCompareStrings('short', 'much-longer-string'), false);
});

test('SessionStore creates, validates, and revokes bearer tokens', () => {
  const store = new SessionStore();
  const { token } = store.createSession();
  assert.equal(store.validateToken(token), true);
  assert.equal(store.validateToken('invalid'), false);
  store.revokeToken(token);
  assert.equal(store.validateToken(token), false);
});

test('SecurityRateLimiter enforces request limit and brute-force lockout', () => {
  const limiter = new SecurityRateLimiter(60_000, 2, 2, 10_000);
  assert.equal(limiter.checkRateLimit('1.2.3.4').allowed, true);
  assert.equal(limiter.checkRateLimit('1.2.3.4').allowed, true);
  assert.equal(limiter.checkRateLimit('1.2.3.4').allowed, false);

  assert.equal(limiter.recordAuthFailure('5.6.7.8').locked, false);
  assert.equal(limiter.recordAuthFailure('5.6.7.8').locked, true);
  assert.equal(limiter.isLockedOut('5.6.7.8').locked, true);
  limiter.recordAuthSuccess('5.6.7.8');
  assert.equal(limiter.isLockedOut('5.6.7.8').locked, false);
});
