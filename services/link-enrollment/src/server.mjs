import { existsSync, lstatSync, unlinkSync } from 'node:fs';
import { spawn } from 'node:child_process';
import { isAbsolute, join } from 'node:path';
import { Directory } from './directory.mjs';
import { RelayDirectory } from './relay.mjs';
import { adminVerifier, privateFile } from './auth.mjs';
import { makeServer } from './http.mjs';
import { smsOptions, relayEnvironment } from './relay-options.mjs';

function required(name) {
  if (!process.env[name]) throw new Error(`required setting: ${name}`);
  return process.env[name];
}
function absolute(name) {
  const path = required(name);
  if (!isAbsolute(path)) throw new Error(`absolute path required: ${name}`);
  return path;
}
function port(value) {
  const result = Number(value);
  if (!Number.isInteger(result) || result < 1 || result > 65535) throw new Error('invalid port');
  return result;
}

async function start() {
  process.umask(0o077);
  const origin = new URL(required('LINK_SITE_ORIGIN'));
  if (origin.protocol !== 'https:' || origin.username || origin.password ||
      origin.pathname !== '/' || origin.search || origin.hash) throw new Error('HTTPS origin required');
  const host = required('LINK_RELAY_HOST');
  if (!/^[A-Za-z0-9.-]{1,253}$/.test(host)) throw new Error('invalid relay host');
  const relayPort = port(process.env.LINK_RELAY_PORT || '4433');
  const httpPort = port(process.env.LINK_HTTP_PORT || '8080');
  const authenticate = adminVerifier(absolute('LINK_ADMIN_TOKEN_FILE'));
  const key = privateFile(absolute('LINK_DIRECTORY_KEY_FILE'), 32);
  const database = absolute('LINK_DATABASE');
  const args = smsOptions(process.env);
  const binary = absolute('LINK_RELAY_BIN');
  const cert = absolute('LINK_RELAY_CERT'), tlsKey = absolute('LINK_RELAY_KEY');
  const directory = new Directory(database, key);
  key.fill(0);
  const restoreMarker = `${database}.restore-reenroll`;
  if (existsSync(restoreMarker)) {
    const marker = lstatSync(restoreMarker);
    if (!marker.isFile() || marker.uid !== process.getuid() || (marker.mode & 0o077))
      throw new Error('unsafe restore marker');
    directory.invalidateAfterRestore(); unlinkSync(restoreMarker);
  }
  const relay = new RelayDirectory(absolute('LINK_RELAY_RUNTIME'));
  await relay.prepare(); await relay.publish(directory.relayCredentials());
  const server = makeServer({ directory, authenticate, relay, origin: origin.origin,
    publicConfig: { relay: { host, port: relayPort, sni: host } } });
  let stopping = false, reconciliation;
  const child = spawn(binary, ['--bind', process.env.LINK_RELAY_BIND || '0.0.0.0',
    '--port', String(relayPort), '--cert', cert, '--key', tlsKey,
    '--creds', join(relay.path, 'credentials'), '--managed-status', join(relay.path, 'status.json'),
    '--first-generation', directory.reserveSessionBase(), ...args],
    { stdio: ['ignore', 'inherit', 'inherit'], env: relayEnvironment(process.env) });
  function stop(failed = false) {
    if (stopping) return;
    stopping = true;
    if (failed) process.exitCode = 1;
    clearInterval(reconciliation);
    child.kill('SIGTERM');
    server.close(() => directory.close());
    const timer = setTimeout(() => child.kill('SIGKILL'), 5000);
    timer.unref();
  }
  child.on('error', () => { console.error('relay failed to start'); stop(true); });
  child.on('exit', () => { if (!stopping) { console.error('relay exited'); stop(true); } });
  server.on('error', () => { console.error('enrollment listener failed'); stop(true); });
  process.on('SIGTERM', () => stop()); process.on('SIGINT', () => stop());
  try { await relay.apply(directory.relayCredentials()); }
  catch { stop(true); throw new Error('relay startup not acknowledged'); }
  server.listen(httpPort, '127.0.0.1', () => console.log(`enrollment listening on 127.0.0.1:${httpPort}`));
  reconciliation = setInterval(() => relay.apply(directory.relayCredentials()).catch(() => {}), 2000);
  reconciliation.unref();
}

start().catch(() => { console.error('enrollment startup failed; check private files and required LINK_* configuration'); process.exitCode = 1; });
