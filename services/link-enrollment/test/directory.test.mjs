import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
import { Directory } from '../src/directory.mjs';
import { Worker } from 'node:worker_threads';

function fixture(t, options) {
  const dir = mkdtempSync(join(tmpdir(), 'dct3-directory-'));
  const key = randomBytes(32); const path = join(dir, 'directory.db');
  const db = new Directory(path, key, options);
  t.after(() => { db.close(); rmSync(dir, { recursive: true, force: true }); });
  return { db, key, path };
}
const claim = () => randomBytes(32).toString('base64url');
test('preview never claims, changes generation or returns credentials; unavailable invites fail closed', t => {
  let now = 1000;
  const { db } = fixture(t, { now: () => now });
  const invite = db.createInvite({ label: 'Friend', extension: '700001', ttlSeconds: 300 }, 'admin');
  const before = db.generation();
  const audit = db.db.prepare('SELECT count(*) AS n FROM audit').get().n;
  assert.deepEqual(db.preview({ token: invite.token }), { extension: '700001', expiresAt: 301000 });
  assert.deepEqual(db.preview({ token: invite.token }), { extension: '700001', expiresAt: 301000 });
  assert.equal(db.generation(), before); assert.equal(db.list().devices.length, 0);
  assert.equal(db.db.prepare('SELECT count(*) AS n FROM audit').get().n, audit);
  db.redeem({ token: invite.token, claim: claim() });
  assert.throws(() => db.preview({ token: invite.token }), /invite_unavailable/);
  const expired = db.createInvite({ label: 'Expired', extension: '700002', ttlSeconds: 300 }, 'admin');
  now = expired.expiresAt;
  assert.throws(() => db.preview({ token: expired.token }), /invite_unavailable/);
  const revoked = db.createInvite({ label: 'Revoked', extension: '700002' }, 'admin');
  db.revokeInvite(revoked.id, 'admin');
  assert.throws(() => db.preview({ token: revoked.token }), /invite_unavailable/);
  assert.throws(() => db.preview({ token: 'x'.repeat(43) }), /invite_unavailable/);
});
test('simultaneous claimants on independent threads produce exactly one installation', async t => {
  const { db, key, path } = fixture(t);
  const invite = db.createInvite({ label: 'Race', extension: '700001' }, 'admin');
  const barrier = new SharedArrayBuffer(4); const signal = new Int32Array(barrier);
  const url = new URL('../src/directory.mjs', import.meta.url).href;
  let ready = 0;
  const results = [0, 1].map(() => new Promise((resolve, reject) => {
    const worker = new Worker(`
      const {parentPort,workerData}=require('node:worker_threads');
      (async()=>{
        const {Directory}=await import(workerData.url);
        const db=new Directory(workerData.path,Buffer.from(workerData.key));
        parentPort.postMessage({ready:true});
        Atomics.wait(new Int32Array(workerData.barrier),0,0,5000);
        try {const d=db.redeem(workerData.request);parentPort.postMessage({ok:true,id:d.deviceId});}
        catch(e){parentPort.postMessage({ok:false,code:e.code});}
        finally{db.close();}
      })().catch(e=>{throw e;});`,
    { eval: true, workerData: { url, path, key, barrier, request: { token: invite.token, claim: claim() } } });
    t.after(() => worker.terminate()); worker.on('error', reject);
    worker.on('message', value => {
      if (value.ready) { if (++ready === 2) { Atomics.store(signal, 0, 1); Atomics.notify(signal, 0); } }
      else resolve(value);
    });
  }));
  const values = await Promise.all(results);
  assert.equal(values.filter(x => x.ok).length, 1);
  assert.equal(values.find(x => !x.ok).code, 'invite_unavailable');
  assert.equal(db.list().devices.length, 1);
});
test('one-use claim is atomic across separate database connections and retryable only by its claimant', t => {
  const { db, key, path } = fixture(t);
  const second = new Directory(path, key); t.after(() => second.close());
  const invite = db.createInvite({ label: 'Friend', extension: '700001' }, 'admin');
  const nonce = claim(); const first = db.redeem({ token: invite.token, claim: nonce });
  assert.deepEqual(second.redeem({ token: invite.token, claim: nonce }), first);
  assert.throws(() => second.redeem({ token: invite.token, claim: claim() }), /invite_unavailable/);
  assert.equal(db.list().devices.length, 1);
  assert.equal(db.generation(), 2);
});
test('expiry, invite revocation, device revocation and reserved capacity fail closed', t => {
  let now = 10000;
  const { db } = fixture(t, { now: () => now, capacity: 2 });
  const first = db.createInvite({ label: 'One', extension: '700001', ttlSeconds: 300 }, 'admin');
  const next = db.createInvite({ label: 'Two', extension: '700002' }, 'admin');
  assert.throws(() => db.createInvite({ label: 'Three', extension: '700003' }, 'admin'), /directory_full/);
  db.revokeInvite(next.id, 'admin');
  assert.throws(() => db.redeem({ token: next.token, claim: claim() }), /invite_unavailable/);
  now += 300001;
  assert.throws(() => db.redeem({ token: first.token, claim: claim() }), /invite_unavailable/);
  const fresh = db.createInvite({ label: 'One', extension: '700001' }, 'admin');
  const nonce = claim(); const device = db.redeem({ token: fresh.token, claim: nonce });
  db.revokeDevice(device.deviceId, 'admin');
  const generation = db.generation(); db.revokeDevice(device.deviceId, 'admin');
  assert.equal(db.generation(), generation);
  assert.throws(() => db.redeem({ token: fresh.token, claim: nonce }), /device_revoked/);
  assert.equal(db.relayCredentials().credentials.length, 0);
});
test('database contains ciphertext, token hashes and audit metadata; public listing contains no credentials', t => {
  const { db, path } = fixture(t);
  const invite = db.createInvite({ label: 'Friend', extension: '700001' }, 'admin');
  const nonce = claim(); const device = db.redeem({ token: invite.token, claim: nonce });
  const listing = JSON.stringify(db.list());
  for (const secret of [invite.token, nonce, device.secret, device.credentialId]) assert.ok(!listing.includes(secret));
  for (const file of [path, `${path}-wal`]) {
    const bytes = readFileSync(file);
    assert.ok(!bytes.includes(invite.token)); assert.ok(!bytes.includes(nonce));
    assert.ok(!bytes.includes(Buffer.from(device.secret, 'hex')));
  }
  const projected = db.relayCredentials();
  assert.equal(projected.credentials[0].secret, device.secret);
});
test('GCM integrity binds secret to device row; malformed/duplicate extensions are rejected', t => {
  const { db } = fixture(t);
  assert.throws(() => db.createInvite({ label: '<test>', extension: '700001\n' }, 'admin'), /invalid_extension/);
  const invite = db.createInvite({ label: '<test>', extension: '700001' }, 'admin');
  assert.throws(() => db.createInvite({ label: 'Other', extension: '700001' }, 'admin'), /extension_in_use/);
  const device = db.redeem({ token: invite.token, claim: claim() });
  db.db.prepare('UPDATE devices SET secret=? WHERE id=?').run(randomBytes(60), device.deviceId);
  assert.throws(() => db.credential(device.deviceId));
});
test('backup recovery invalidates all credentials and invitations before serving', t => {
  const { db } = fixture(t);
  const first = db.createInvite({ label: 'One', extension: '700001' }, 'admin');
  const nonce = claim(); const device = db.redeem({ token: first.token, claim: nonce });
  const pending = db.createInvite({ label: 'Two', extension: '700002' }, 'admin');
  db.invalidateAfterRestore();
  assert.equal(db.relayCredentials().credentials.length, 0);
  assert.throws(() => db.credential(device.deviceId), /device_revoked/);
  assert.throws(() => db.redeem({ token: first.token, claim: nonce }), /invite_unavailable/);
  assert.throws(() => db.redeem({ token: pending.token, claim: claim() }), /invite_unavailable/);
});
