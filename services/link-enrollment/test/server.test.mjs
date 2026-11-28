import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawn, spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { createServer } from 'node:net';
import { createSocket } from 'node:dgram';
import { setTimeout as delay } from 'node:timers/promises';

async function unusedPort(udp = false) {
  const socket = udp ? createSocket('udp4') : createServer();
  await new Promise(resolve => udp ? socket.bind(0, '127.0.0.1', resolve) : socket.listen(0, '127.0.0.1', resolve));
  const port = socket.address().port;
  await new Promise(resolve => socket.close(resolve));
  return port;
}

test('self-hosted service enrolls and revokes only after real relay adoption', { timeout: 25000 }, async t => {
  assert.ok(process.env.LINK_TEST_RELAY_BIN, 'run make enrollment-test with a built relay');
  const root = fileURLToPath(new URL('../', import.meta.url));
  const dir = mkdtempSync(join(tmpdir(), 'dct3-enrollment-'));
  const operator = join(dir, 'operator');
  const init = spawnSync(process.execPath, [join(root, 'init.mjs'), operator], { encoding: 'utf8' });
  assert.equal(init.status, 0);
  const cert = join(dir, 'cert.pem'), key = join(dir, 'key.pem');
  const tls = spawnSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
    '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1',
    '-keyout', key, '-out', cert], { timeout: 15000, stdio: 'ignore' });
  assert.equal(tls.status, 0);
  const httpPort = await unusedPort(), relayPort = await unusedPort(true);
  const runtime = join(dir, 'runtime');
  const child = spawn(process.execPath, [join(root, 'src/server.mjs')], { detached: true,
    env: { PATH: process.env.PATH, HOME: dir, LANG: 'C',
      LINK_SITE_ORIGIN: 'https://join.example.test', LINK_HTTP_PORT: String(httpPort),
      LINK_RELAY_HOST: 'localhost', LINK_RELAY_BIND: '127.0.0.1', LINK_RELAY_PORT: String(relayPort),
      LINK_RELAY_BIN: resolve(process.env.LINK_TEST_RELAY_BIN),
      LINK_DIRECTORY_KEY_FILE: join(operator, 'directory-key'), LINK_ADMIN_TOKEN_FILE: join(operator, 'admin-token'),
      LINK_DATABASE: join(dir, 'directory.sqlite3'), LINK_RELAY_RUNTIME: runtime,
      LINK_RELAY_CERT: cert, LINK_RELAY_KEY: key,
    }, stdio: 'ignore' });
  const exited = new Promise(resolve => child.once('exit', resolve));
  t.after(async () => {
    try { process.kill(-child.pid, 'SIGTERM'); } catch {}
    await Promise.race([exited, delay(5000)]);
    try { process.kill(-child.pid, 'SIGKILL'); } catch {}
    await exited;
    rmSync(dir, { recursive: true, force: true });
  });
  const base = `http://127.0.0.1:${httpPort}`;
  let ready = false;
  for (let n = 0; n < 150 && child.exitCode === null; n++) {
    try { ready = (await fetch(base+'/link/api/health', { signal: AbortSignal.timeout(500) })).ok; } catch {}
    if (ready) break;
    await delay(50);
  }
  assert.ok(ready, 'service and managed relay must start');
  const token = readFileSync(join(operator, 'admin-token'), 'utf8').trim();
  const request = (path, value, admin = false) => fetch(base+'/link/api'+path, {
    method: value === undefined ? 'GET' : 'POST', signal: AbortSignal.timeout(8000),
    headers: { 'Content-Type': 'application/json', ...(admin ? { Authorization: `Bearer ${token}` } : {}) },
    ...(value === undefined ? {} : { body: JSON.stringify(value) }) });
  assert.equal((await request('/admin/directory')).status, 401);
  const created = await request('/admin/invites', { label: 'Self hosted', extension: '700001' }, true);
  assert.equal(created.status, 201);
  const invite = await created.json();
  assert.ok(invite.url.startsWith('https://join.example.test/link/#invite='));
  const preview = await (await request('/invitation', { token: invite.token })).json();
  assert.equal(preview.firmware, null);
  const claim = randomBytes(32).toString('base64url');
  const response = await request('/enroll', { token: invite.token, claim });
  assert.equal(response.status, 200);
  const device = await response.json();
  assert.deepEqual(device.relay, { host: 'localhost', port: relayPort, sni: 'localhost' });
  assert.match(device.secret, /^[0-9a-f]{64}$/);
  const adopted = JSON.parse(readFileSync(join(runtime, 'status.json')));
  assert.ok(adopted.generation >= device.generation);
  const retry = await (await request('/enroll', { token: invite.token, claim })).json();
  assert.equal(retry.deviceId, device.deviceId); assert.equal(retry.secret, device.secret);
  assert.equal((await request('/enroll', { token: invite.token, claim: randomBytes(32).toString('base64url') })).status, 410);
  const listing = await (await request('/admin/directory', undefined, true)).text();
  assert.ok(!listing.includes(device.secret) && !listing.includes(token));
  assert.equal((await request(`/admin/devices/${device.deviceId}/revoke`, {}, true)).status, 200);
  assert.ok(!readFileSync(join(runtime, 'credentials'), 'utf8').includes(device.deviceId));
  assert.equal((await request('/enroll', { token: invite.token, claim })).status, 410);
  const page = await (await fetch(base+'/link/')).text();
  assert.ok(page.includes('tools/gsm_link.py join'));
  assert.ok(!page.includes('retro-phone.com'));
});
