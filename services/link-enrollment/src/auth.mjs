import { readFileSync, lstatSync } from 'node:fs';
import { timingSafeEqual } from 'node:crypto';

export function privateFile(path, bytes) {
  const info = lstatSync(path);
  if (!info.isFile() || info.uid !== process.getuid() || (info.mode & 0o077) ||
      info.size > 1024) throw new Error('private operator-owned file required');
  const data = readFileSync(path);
  if (bytes !== undefined && data.length !== bytes) throw new Error('invalid private file length');
  return data;
}

export function adminVerifier(path) {
  const token = privateFile(path).toString('utf8').trim();
  if (!/^[A-Za-z0-9_-]{43}$/.test(token)) throw new Error('invalid admin token file');
  const expected = Buffer.from(token);
  return async authorization => {
    const match = /^Bearer ([A-Za-z0-9_-]{43})$/.exec(authorization || '');
    if (!match || !timingSafeEqual(Buffer.from(match[1]), expected)) throw new Error('unauthorized');
    return 'operator';
  };
}
