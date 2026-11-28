import { DatabaseSync } from 'node:sqlite';
import { randomBytes, createHash, createCipheriv, createDecipheriv } from 'node:crypto';
import { chmodSync, lstatSync, mkdirSync } from 'node:fs';
import { dirname } from 'node:path';

export class DirectoryError extends Error {
  constructor(code, status = 400) { super(code); this.code = code; this.status = status; }
}
const fail = (code, status) => { throw new DirectoryError(code, status); };
const digest = value => createHash('sha256').update(value).digest('hex');
const opaque = () => randomBytes(24).toString('base64url');
const tokenPattern = /^[A-Za-z0-9_-]{43}$/;
const idPattern = /^[A-Za-z0-9_-]{16,64}$/;
const valid = (condition, code) => { if (!condition) fail(code); };

// Secrets must be recoverable for the existing HMAC wire protocol. Keep only
// AES-GCM ciphertext in SQLite; the key is supplied separately by the operator.
function seal(key, id, secret) {
  const nonce = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, nonce);
  cipher.setAAD(Buffer.from(`dct3-link-device-v1:${id}`));
  return Buffer.concat([nonce, cipher.update(secret), cipher.final(), cipher.getAuthTag()]);
}
function open(key, id, value) {
  const data = Buffer.from(value);
  const cipher = createDecipheriv('aes-256-gcm', key, data.subarray(0, 12));
  cipher.setAAD(Buffer.from(`dct3-link-device-v1:${id}`));
  cipher.setAuthTag(data.subarray(-16));
  return Buffer.concat([cipher.update(data.subarray(12, -16)), cipher.final()]);
}

export class Directory {
  constructor(path, key, { now = Date.now, capacity = 16 } = {}) {
    valid(Buffer.isBuffer(key) && key.length === 32, 'invalid_key');
    valid(Number.isInteger(capacity) && capacity > 0 && capacity <= 16, 'invalid_capacity');
    this.key = Buffer.from(key); this.now = now; this.capacity = capacity;
    mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
    const parent = lstatSync(dirname(path));
    valid(parent.isDirectory() && parent.uid === process.getuid() && !(parent.mode & 0o077), 'private_directory_required');
    try {
      const stat = lstatSync(path);
      valid(stat.isFile() && stat.uid === process.getuid() && !(stat.mode & 0o077), 'private_database_required');
    } catch (e) { if (e.code !== 'ENOENT') throw e; }
    this.db = new DatabaseSync(path);
    chmodSync(path, 0o600);
    this.db.exec(`PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;
      PRAGMA busy_timeout=5000;
      CREATE TABLE IF NOT EXISTS meta (id INTEGER PRIMARY KEY CHECK(id=1), generation INTEGER NOT NULL);
      INSERT OR IGNORE INTO meta VALUES(1, 1);
      CREATE TABLE IF NOT EXISTS session_fence (id INTEGER PRIMARY KEY CHECK(id=1), next_base INTEGER NOT NULL);
      INSERT OR IGNORE INTO session_fence VALUES(1, 1);
      CREATE TABLE IF NOT EXISTS invitations (
        id TEXT PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE, label TEXT NOT NULL,
        extension TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
        revoked_at INTEGER, claimed_at INTEGER, claim_hash TEXT, device_id TEXT);
      CREATE TABLE IF NOT EXISTS devices (
        id TEXT PRIMARY KEY, credential_id TEXT NOT NULL UNIQUE, label TEXT NOT NULL,
        extension TEXT NOT NULL, secret BLOB NOT NULL, slot INTEGER,
        created_at INTEGER NOT NULL, revoked_at INTEGER,
        CHECK((revoked_at IS NULL AND slot IS NOT NULL) OR (revoked_at IS NOT NULL AND slot IS NULL)));
      CREATE UNIQUE INDEX IF NOT EXISTS active_extension ON devices(extension) WHERE revoked_at IS NULL;
      CREATE UNIQUE INDEX IF NOT EXISTS active_slot ON devices(slot) WHERE revoked_at IS NULL;
      CREATE TABLE IF NOT EXISTS audit (
        id INTEGER PRIMARY KEY, at INTEGER NOT NULL, actor TEXT NOT NULL,
        action TEXT NOT NULL, target TEXT NOT NULL);
    `);
  }
  close() { this.db.close(); this.key.fill(0); }
  transaction(fn) {
    this.db.exec('BEGIN IMMEDIATE');
    try { const result = fn(); this.db.exec('COMMIT'); return result; }
    catch (e) { this.db.exec('ROLLBACK'); throw e; }
  }
  generation() { return this.db.prepare('SELECT generation FROM meta WHERE id=1').get().generation; }
  reserveSessionBase() {
    return this.transaction(() => {
      const base = this.db.prepare('SELECT next_base FROM session_fence WHERE id=1').get().next_base;
      if (!Number.isSafeInteger(base + 4294967296)) throw new Error('session generation capacity exhausted');
      this.db.prepare('UPDATE session_fence SET next_base=? WHERE id=1').run(base + 4294967296);
      return String(base);
    });
  }
  bump() { this.db.exec('UPDATE meta SET generation=generation+1 WHERE id=1'); }
  audit(actor, action, target) {
    this.db.prepare('INSERT INTO audit(at,actor,action,target) VALUES(?,?,?,?)')
      .run(this.now(), actor, action, target);
  }
  createInvite({ label, extension, ttlSeconds = 86400 }, actor) {
    valid(typeof label === 'string' && label.trim().length > 0 && label.length <= 80 && !/[\x00-\x1f\x7f]/.test(label), 'invalid_label');
    valid(typeof extension === 'string' && /^[1-9][0-9]{2,11}$/.test(extension), 'invalid_extension');
    valid(Number.isInteger(ttlSeconds) && ttlSeconds >= 300 && ttlSeconds <= 604800, 'invalid_expiry');
    return this.transaction(() => {
      const now = this.now();
      const used = this.db.prepare('SELECT 1 FROM devices WHERE extension=? AND revoked_at IS NULL').get(extension);
      const pending = this.db.prepare('SELECT 1 FROM invitations WHERE extension=? AND revoked_at IS NULL AND claimed_at IS NULL AND expires_at>?').get(extension, now);
      if (used || pending) fail('extension_in_use', 409);
      const active = this.db.prepare('SELECT count(*) AS n FROM devices WHERE revoked_at IS NULL').get().n;
      const reserved = this.db.prepare('SELECT count(*) AS n FROM invitations WHERE revoked_at IS NULL AND claimed_at IS NULL AND expires_at>?').get(now).n;
      if (active + reserved >= this.capacity) fail('directory_full', 409);
      const id = opaque(); const token = randomBytes(32).toString('base64url');
      const expiresAt = now + ttlSeconds * 1000;
      this.db.prepare('INSERT INTO invitations(id,token_hash,label,extension,created_at,expires_at) VALUES(?,?,?,?,?,?)')
        .run(id, digest(token), label.trim(), extension, now, expiresAt);
      this.audit(actor, 'invite.create', id);
      return { id, token, label: label.trim(), extension, expiresAt };
    });
  }
  preview({ token }) {
    valid(typeof token === 'string' && tokenPattern.test(token), 'invalid_invite');
    const inv = this.db.prepare(`SELECT extension,expires_at,revoked_at,claimed_at
      FROM invitations WHERE token_hash=?`).get(digest(token));
    if (!inv || inv.revoked_at !== null || inv.claimed_at !== null || inv.expires_at <= this.now())
      fail('invite_unavailable', 410);
    return { extension: inv.extension, expiresAt: inv.expires_at };
  }
  redeem({ token, claim }) {
    valid(typeof token === 'string' && tokenPattern.test(token), 'invalid_invite');
    valid(typeof claim === 'string' && tokenPattern.test(claim), 'invalid_claim');
    return this.transaction(() => {
      const inv = this.db.prepare('SELECT * FROM invitations WHERE token_hash=?').get(digest(token));
      if (!inv || inv.revoked_at !== null || inv.expires_at <= this.now()) fail('invite_unavailable', 410);
      if (inv.claimed_at !== null) {
        if (inv.claim_hash !== digest(claim)) fail('invite_unavailable', 410);
        return this.credential(inv.device_id);
      }
      const used = this.db.prepare('SELECT slot FROM devices WHERE revoked_at IS NULL').all();
      const slots = new Set(used.map(x => x.slot));
      let slot = 0; while (slots.has(slot)) slot++;
      if (slot >= this.capacity) fail('directory_full', 409);
      const id = opaque(); const credentialId = opaque(); const secret = randomBytes(32);
      const now = this.now();
      this.db.prepare('INSERT INTO devices(id,credential_id,label,extension,secret,slot,created_at) VALUES(?,?,?,?,?,?,?)')
        .run(id, credentialId, inv.label, inv.extension, seal(this.key, id, secret), slot, now);
      secret.fill(0);
      this.db.prepare('UPDATE invitations SET claimed_at=?,claim_hash=?,device_id=? WHERE id=?')
        .run(now, digest(claim), id, inv.id);
      this.bump(); this.audit('enrollment', 'device.enroll', id);
      return this.credential(id);
    });
  }
  credential(id) {
    const row = this.db.prepare('SELECT * FROM devices WHERE id=? AND revoked_at IS NULL').get(id);
    if (!row) fail('device_revoked', 410);
    return { deviceId: row.id, credentialId: row.credential_id, extension: row.extension,
      secret: open(this.key, row.id, row.secret).toString('hex'), generation: this.generation() };
  }
  revokeDevice(id, actor) {
    valid(typeof id === 'string' && idPattern.test(id), 'invalid_device');
    return this.transaction(() => {
      const row = this.db.prepare('SELECT revoked_at FROM devices WHERE id=?').get(id);
      if (!row) fail('device_not_found', 404);
      if (row.revoked_at === null) {
        this.db.prepare('UPDATE devices SET revoked_at=?,slot=NULL WHERE id=?').run(this.now(), id);
        this.bump(); this.audit(actor, 'device.revoke', id);
      }
      return { generation: this.generation() };
    });
  }
  revokeInvite(id, actor) {
    valid(typeof id === 'string' && idPattern.test(id), 'invalid_invite');
    return this.transaction(() => {
      const row = this.db.prepare('SELECT claimed_at,revoked_at FROM invitations WHERE id=?').get(id);
      if (!row) fail('invite_not_found', 404);
      if (row.claimed_at !== null) fail('invite_already_claimed', 409);
      if (row.revoked_at === null) {
        this.db.prepare('UPDATE invitations SET revoked_at=? WHERE id=?').run(this.now(), id);
        this.audit(actor, 'invite.revoke', id);
      }
    });
  }
  invalidateAfterRestore() {
    return this.transaction(() => {
      const now = this.now();
      this.db.prepare('UPDATE devices SET revoked_at=?,slot=NULL WHERE revoked_at IS NULL').run(now);
      this.db.prepare('UPDATE invitations SET revoked_at=? WHERE revoked_at IS NULL').run(now);
      this.bump(); this.audit('operator', 'restore.invalidate_all', '*');
    });
  }
  list() {
    return {
      capacity: this.capacity, generation: this.generation(),
      devices: this.db.prepare(`SELECT id,label,extension,created_at AS createdAt,
        revoked_at AS revokedAt FROM devices ORDER BY created_at DESC`).all(),
      invitations: this.db.prepare(`SELECT id,label,extension,created_at AS createdAt,
        expires_at AS expiresAt,revoked_at AS revokedAt,claimed_at AS claimedAt
        FROM invitations ORDER BY created_at DESC LIMIT 200`).all(),
    };
  }
  // Private adapter input only; never serve this projection through HTTP.
  relayCredentials() {
    return { generation: this.generation(), credentials: this.db.prepare(
      'SELECT id,credential_id,extension,secret,slot FROM devices WHERE revoked_at IS NULL ORDER BY slot'
    ).all().map(row => ({ slot: row.slot, deviceId: row.id, credentialId: row.credential_id,
      extension: row.extension, secret: open(this.key, row.id, row.secret).toString('hex') })) };
  }
}
