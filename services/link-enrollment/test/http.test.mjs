import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
import { Directory } from '../src/directory.mjs';
import { makeServer } from '../src/http.mjs';

test('HTTP admission, no-store credentials and durable revoke despite relay failure', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'dct3-http-'));
  const directory = new Directory(join(dir, 'db'), randomBytes(32));
  let failRelay = false; let adopted = 1;
  const adminToken = randomBytes(32).toString('base64url');
  const relay = {
    async apply(snapshot) { if (failRelay) throw new Error('unavailable'); adopted = snapshot.generation; },
    async status() { return { healthy: !failRelay, generation: adopted, devices: [] }; },
  };
  const server = makeServer({ directory, relay,
    authenticate: async token => { if (token !== `Bearer ${adminToken}`) throw new Error('unauthorized'); return 'test-admin'; },
    publicConfig: { relay: { host: 'relay.example.com', port: 443, sni: 'relay.example.com' } },
    origin: 'https://example.com',
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(async () => { await new Promise(resolve => server.close(resolve)); directory.close(); rmSync(dir, { recursive: true, force: true }); });
  const base = `http://127.0.0.1:${server.address().port}/link/api`;
  const request = (path, value, admin = false, origin = 'https://example.com') => fetch(base + path, {
    method: value === undefined ? 'GET' : 'POST',
    headers: { 'Content-Type': 'application/json', Origin: origin, ...(admin ? { Authorization: `Bearer ${adminToken}` } : {}) },
    ...(value === undefined ? {} : { body: JSON.stringify(value) }),
  });
  assert.equal((await request('/admin/directory')).status, 401);
  assert.equal((await request('/admin/invites', {}, true, 'https://evil.example')).status, 403);
  let response = await request('/admin/invites', { label: '<img src=x>', extension: '700001' }, true);
  assert.equal(response.status, 201); const invite = await response.json();
  assert.ok(invite.url.startsWith('https://example.com/link/#invite='));
  const claim = randomBytes(32).toString('base64url');
  failRelay = true;
  assert.equal((await request('/enroll', { token: invite.token, claim })).status, 503);
  assert.equal(directory.list().devices.length, 1);
  failRelay = false;
  response = await request('/enroll', { token: invite.token, claim });
  assert.equal(response.status, 200); assert.equal(response.headers.get('cache-control'), 'no-store');
  const device = await response.json(); assert.match(device.secret, /^[0-9a-f]{64}$/);
  const listing = await (await request('/admin/directory', undefined, true)).text();
  assert.ok(!listing.includes(device.secret)); assert.ok(!listing.includes(device.credentialId));
  assert.equal((await request('/enroll', { token: invite.token, claim: randomBytes(32).toString('base64url') })).status, 410);
  failRelay = true;
  assert.equal((await request(`/admin/devices/${device.deviceId}/revoke`, {}, true)).status, 503);
  assert.equal(directory.relayCredentials().credentials.length, 0);
  failRelay = false;
  assert.equal((await request(`/admin/devices/${device.deviceId}/revoke`, {}, true)).status, 200);
  assert.equal((await request('/enroll', { token: invite.token, claim })).status, 410);
});

test('invited firmware preview is read-only and revocation wins an in-flight signature', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'dct3-preview-'));
  const directory = new Directory(join(dir, 'db'), randomBytes(32));
  let adopted = 0, signed = 0, revoke;
  const server = makeServer({ directory, relay: { async apply() { adopted++; } },
    authenticate: async () => { throw new Error(); }, publicConfig: {}, origin: 'https://example.com',
    firmwareShare: async () => { signed++; if (revoke) revoke(); return { url: 'https://storage.example/pinned', sha256: 'a'.repeat(64), bytes: 123 }; },
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(async () => { await new Promise(resolve => server.close(resolve)); directory.close(); rmSync(dir, { recursive: true, force: true }); });
  const request = token => fetch(`http://127.0.0.1:${server.address().port}/link/api/invitation`, {
    method: 'POST', headers: { 'Content-Type': 'application/json', Origin: 'https://example.com' }, body: JSON.stringify({ token }),
  });
  const invite = directory.createInvite({ label: 'Preview', extension: '700001' }, 'test');
  const response = await request(invite.token);
  assert.equal(response.status, 200); assert.equal(response.headers.get('cache-control'), 'no-store');
  const value = await response.json(); assert.deepEqual(Object.keys(value).sort(), ['expiresAt', 'extension', 'firmware']);
  assert.equal(directory.list().devices.length, 0); assert.equal(directory.generation(), 1);
  assert.equal(adopted, 0); assert.equal(signed, 1);
  assert.equal((await request('z'.repeat(43))).status, 410); assert.equal(signed, 1);
  revoke = () => directory.revokeInvite(invite.id, 'test');
  assert.equal((await request(invite.token)).status, 410);
  assert.equal(adopted, 0); assert.equal(directory.list().devices.length, 0);
});
