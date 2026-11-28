#!/usr/bin/env node
import { mkdirSync, openSync, closeSync, writeFileSync, lstatSync, fsyncSync } from 'node:fs';
import { resolve, join } from 'node:path';
import { randomBytes } from 'node:crypto';

const path = process.argv[2];
if (!path || process.argv.length !== 3) {
  console.error('usage: node services/link-enrollment/init.mjs NEW_PRIVATE_DIRECTORY'); process.exit(2);
}
process.umask(0o077);
const directory = resolve(path);
// A fresh directory prevents partial initialization from overwriting old keys.
mkdirSync(directory, { mode: 0o700 });
const info = lstatSync(directory);
if (!info.isDirectory() || info.uid !== process.getuid() || (info.mode & 0o077)) throw new Error('private directory required');
for (const [name, data] of [['directory-key', randomBytes(32)],
                           ['admin-token', randomBytes(32).toString('base64url')+'\n']]) {
  const fd = openSync(join(directory, name), 'wx', 0o600);
  try { writeFileSync(fd, data); fsyncSync(fd); } finally { closeSync(fd); }
}
const fd = openSync(directory, 'r');
try { fsyncSync(fd); } finally { closeSync(fd); }
console.log('Created private directory key and admin token. Keep both outside source control; no secret was printed.');
