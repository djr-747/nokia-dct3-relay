#!/usr/bin/env node
import { adminVerifier, privateFile } from './src/auth.mjs';

async function main() {
  const [command, id, label, ttl] = process.argv.slice(2);
  let route, method = 'POST', value = {};
  if (command === 'list' && !id) { route = '/admin/directory'; method = 'GET'; }
  else if (command === 'invite' && /^[1-9][0-9]{2,11}$/.test(id || '') && label) {
    route = '/admin/invites'; value = { extension: id, label, ttlSeconds: ttl === undefined ? 86400 : Number(ttl) };
  } else if (['revoke-device', 'revoke-invite'].includes(command) && /^[A-Za-z0-9_-]{16,64}$/.test(id || '') && !label) {
    route = `/admin/${command === 'revoke-device' ? 'devices' : 'invites'}/${id}/revoke`;
  } else throw new Error('usage: admin.mjs list | invite EXTENSION LABEL [TTL_SECONDS] | revoke-device ID | revoke-invite ID');
  const origin = new URL(process.env.LINK_ADMIN_ORIGIN || 'http://127.0.0.1:8080');
  if (origin.username || origin.password || origin.pathname !== '/' || origin.search || origin.hash ||
      !(origin.protocol === 'https:' || (origin.protocol === 'http:' && origin.hostname === '127.0.0.1')))
    throw new Error('admin origin must use HTTPS or local loopback HTTP');
  const path = process.env.LINK_ADMIN_TOKEN_FILE;
  adminVerifier(path); // Validate the private file and token format first.
  const token = privateFile(path).toString('utf8').trim();
  const response = await fetch(`${origin.origin}/link/api${route}`, { method,
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
    ...(method === 'POST' ? { body: JSON.stringify(value) } : {}),
    redirect: 'error', signal: AbortSignal.timeout(15000) });
  if (!response.ok) throw new Error(`admin request failed (HTTP ${response.status})`);
  let bytes = 0; const chunks = [];
  for await (const chunk of response.body) {
    bytes += chunk.length;
    if (bytes > 128 * 1024) throw new Error('admin response too large');
    chunks.push(chunk);
  }
  const result = JSON.parse(Buffer.concat(chunks).toString('utf8'));
  // Invite creation intentionally prints the shareable URL once. Other
  // directory projections never expose device secrets or the admin token.
  console.log(command === 'invite' ? result.url : JSON.stringify(result, null, 2));
}
main().catch(error => { console.error(error.message); process.exitCode = 1; });
