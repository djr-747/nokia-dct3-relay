import { mkdir, lstat, open, rename, readFile, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';

// Private local projection on tmpfs. The daemon acknowledges adoption only after
// applying the active set and pumping away fenced QUIC bindings.
export class RelayDirectory {
  constructor(path) { this.path = path; this.chain = Promise.resolve(); this.written = 0; }
  async prepare() {
    await mkdir(this.path, { recursive: true, mode: 0o700 });
    const stat = await lstat(this.path);
    if (!stat.isDirectory() || (stat.mode & 0o077) || stat.uid !== process.getuid()) throw new Error('private relay directory required');
    await rm(join(this.path, 'status.json'), { force: true });
  }
  async publish(snapshot) {
    if (snapshot.generation <= this.written) return;
    const lines = [`# generation ${snapshot.generation}`];
    for (const c of snapshot.credentials) {
      if (!/^[A-Za-z0-9_-]{16,64}$/.test(c.deviceId) || !/^[A-Za-z0-9_-]{16,64}$/.test(c.credentialId) ||
          !/^[1-9][0-9]{2,11}$/.test(c.extension) || !/^[0-9a-f]{64}$/.test(c.secret)) throw new Error('invalid relay projection');
      lines.push(`${c.extension} ${c.credentialId} ${c.deviceId} ${c.secret}`);
    }
    const temp = join(this.path, 'credentials.new');
    const file = await open(temp, 'wx', 0o600).catch(async e => {
      if (e.code !== 'EEXIST') throw e;
      // Never follow a symlink left at a privileged exchange path.
      const stat = await lstat(temp); if (!stat.isFile() || stat.uid !== process.getuid()) throw e;
      const { constants } = await import('node:fs');
      return open(temp, constants.O_WRONLY | constants.O_TRUNC | constants.O_NOFOLLOW, 0o600);
    });
    try { await file.chmod(0o600); await file.writeFile(`${lines.join('\n')}\n`); await file.sync(); }
    finally { await file.close(); }
    await rename(temp, join(this.path, 'credentials')); this.written = snapshot.generation;
  }
  async status() {
    try {
      const text = await readFile(join(this.path, 'status.json'), 'utf8');
      if (text.length > 16384) throw new Error('oversize status');
      const value = JSON.parse(text);
      if (!Number.isSafeInteger(value.generation) || !Array.isArray(value.devices) || value.devices.length > 16 ||
          !Number.isFinite(value.updatedAt) || Math.abs(Date.now() - value.updatedAt) > 3000) throw new Error('stale status');
      return { ...value, healthy: true };
    } catch { return { healthy: false, generation: 0, devices: [] }; }
  }
  async apply(snapshot) {
    const write = this.chain.then(() => this.publish(snapshot));
    this.chain = write.catch(() => {}); await write;
    const until = Date.now() + 5000;
    do {
      const status = await this.status();
      if (status.healthy && status.generation >= snapshot.generation) return;
      await delay(50);
    } while (Date.now() < until);
    throw new Error('relay update not acknowledged');
  }
}
