import { createServer } from 'node:http';
import { DirectoryError } from './directory.mjs';
import { readFileSync } from 'node:fs';

const security = {
  'Cache-Control': 'no-store', 'Content-Type': 'application/json; charset=utf-8',
  'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer',
  'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'",
};
async function body(req) {
  const chunks = []; let bytes = 0;
  for await (const chunk of req) {
    bytes += chunk.length;
    if (bytes > 4096) throw new DirectoryError('body_too_large', 413);
    chunks.push(chunk);
  }
  try {
    const value = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error();
    return value;
  } catch { throw new DirectoryError('invalid_json'); }
}

export function makeServer({ directory, authenticate, relay, publicConfig, origin, inviteOrigin = origin, firmwareShare }) {
  if (!origin?.startsWith('https://') || !inviteOrigin?.startsWith('https://')) throw new Error('HTTPS public origin required');
  // A global bounded token bucket protects the unauthenticated bootstrap route.
  // Edge throttling adds per-source limits; no unbounded in-process IP map.
  let tokens = 10; let refill = Date.now();
  const server = createServer(async (req, res) => {
    const reply = (status, data) => { res.writeHead(status, security); res.end(JSON.stringify(data)); };
    try {
      const path = new URL(req.url, 'http://internal').pathname;
      if (req.method === 'GET' && ['/link', '/link/', '/link/join.js'].includes(path)) {
        const script = path.endsWith('.js');
        const content = readFileSync(new URL(script ? '../public/join.js' : '../public/join.html', import.meta.url));
        res.writeHead(200, { ...security,
          'Content-Type': script ? 'application/javascript; charset=utf-8' : 'text/html; charset=utf-8',
          'Content-Security-Policy': "default-src 'none'; script-src 'self'; frame-ancestors 'none'; base-uri 'none'" });
        return res.end(content);
      }
      if (req.method === 'GET' && path === '/link/api/config') return reply(200, publicConfig);
      if (req.method === 'GET' && path === '/link/api/health') return reply(200, { ok: true });
      if (!path.startsWith('/link/api/')) return reply(404, { error: 'not_found' });
      if (req.method !== 'GET') {
        if (req.headers.origin && req.headers.origin !== origin) return reply(403, { error: 'origin_rejected' });
        if (req.headers['content-type']?.split(';')[0] !== 'application/json') return reply(415, { error: 'json_required' });
      }
      if (req.method === 'POST' && (path === '/link/api/enroll' || path === '/link/api/invitation')) {
        const now = Date.now(); tokens = Math.min(10, tokens + (now - refill) / 6000); refill = now;
        if (tokens < 1) return reply(429, { error: 'rate_limited' }); tokens--;
        const request = await body(req);
        if (path === '/link/api/invitation') {
          directory.preview(request);
          const firmware = firmwareShare ? await firmwareShare() : null;
          // Revocation or another claimant may win during asynchronous signing.
          return reply(200, { ...directory.preview(request), firmware });
        }
        const result = directory.redeem(request);
        // Do not acknowledge usable enrollment until the running relay adopted it.
        // Same-claim retry recovers a lost response or a relay outage safely.
        await relay.apply(directory.relayCredentials());
        directory.credential(result.deviceId); // revocation may win during the async adoption wait
        return reply(200, { ...result, relay: publicConfig.relay });
      }
      let actor;
      try { actor = await authenticate(req.headers.authorization); }
      catch { return reply(401, { error: 'unauthorized' }); }
      if (req.method === 'GET' && path === '/link/api/admin/directory') {
        const status = await relay.status();
        return reply(200, { ...directory.list(), relay: status });
      }
      if (req.method === 'POST' && path === '/link/api/admin/invites') {
        const invite = directory.createInvite(await body(req), actor);
        return reply(201, { ...invite, url: `${inviteOrigin}/link/#invite=${invite.token}` });
      }
      const revoke = /^\/link\/api\/admin\/(devices|invites)\/([A-Za-z0-9_-]{16,64})\/revoke$/.exec(path);
      if (req.method === 'POST' && revoke) {
        await body(req);
        let generation;
        if (revoke[1] === 'devices') {
          generation = directory.revokeDevice(revoke[2], actor).generation;
          await relay.apply(directory.relayCredentials());
        } else { directory.revokeInvite(revoke[2], actor); generation = directory.generation(); }
        return reply(200, { ok: true, generation });
      }
      reply(404, { error: 'not_found' });
    } catch (e) {
      // Never echo request bodies, secrets, paths or provider errors.
      reply(e instanceof DirectoryError ? e.status : 503,
        { error: e instanceof DirectoryError ? e.code : 'service_unavailable' });
    }
  });
  server.requestTimeout = 10000; server.headersTimeout = 10000;
  server.maxHeadersCount = 32; server.maxConnections = 64;
  return server;
}
