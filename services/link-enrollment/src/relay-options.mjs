import { isAbsolute } from 'node:path';

// An unconfigured installation retains voice-only operation. SMS is admitted
// only with an explicit persistent database and a packaged, absolute worker.
export function smsOptions(env) {
  const database = env.LINK_SMS_DATABASE;
  const worker = env.LINK_SMS_WORKER;
  if (!database && !worker) return ['--voice-only'];
  if (!database || !worker || !isAbsolute(database) || !isAbsolute(worker)) {
    throw new Error('SMS requires absolute LINK_SMS_DATABASE and LINK_SMS_WORKER paths');
  }
  if (database === env.LINK_DATABASE) throw new Error('SMS and directory databases must be separate');
  return ['--sms-database', database, '--sms-worker', worker];
}

// The child gets only its executable search path and opt-in recorder settings.
// Do not inherit admin tokens, directory keys or unrelated service settings.
export function relayEnvironment(env) {
  const child = { PATH: env.PATH };
  for (const key of ['GSM_LINK_RELAY_CAPTURE_FILE', 'GSM_LINK_RELAY_CAPTURE_PAIR',
                     'GSM_LINK_RELAY_CAPTURE_SECONDS', 'GSM_LINK_RELAY_CAPTURE_MIB']) {
    if (typeof env[key] === 'string' && env[key]) child[key] = env[key];
  }
  return child;
}
