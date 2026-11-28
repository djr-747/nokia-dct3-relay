import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, chmodSync, symlinkSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
import { adminVerifier, privateFile } from '../src/auth.mjs';

test('admin authentication requires a private file and exact generated token', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'dct3-admin-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const path = join(dir, 'token'), token = randomBytes(32).toString('base64url');
  writeFileSync(path, token+'\n', { mode: 0o600 });
  const authenticate = adminVerifier(path);
  assert.equal(await authenticate(`Bearer ${token}`), 'operator');
  for (const value of [undefined, '', token, `Bearer ${randomBytes(32).toString('base64url')}`,
                       `Bearer ${token} `]) await assert.rejects(authenticate(value));
  chmodSync(path, 0o644);
  assert.throws(() => adminVerifier(path), /private/);
  chmodSync(path, 0o600);
  const alias = join(dir, 'alias'); symlinkSync(path, alias);
  assert.throws(() => privateFile(alias), /private/);
  assert.throws(() => privateFile(path, 32), /length/);
});
