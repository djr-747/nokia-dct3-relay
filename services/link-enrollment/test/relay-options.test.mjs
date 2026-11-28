import test from 'node:test';
import assert from 'node:assert/strict';
import { smsOptions, relayEnvironment } from '../src/relay-options.mjs';

test('voice-only remains explicit until both durable SMS paths are configured', () => {
  assert.deepEqual(smsOptions({}), ['--voice-only']);
  const env = { LINK_DATABASE: '/state/directory.db', LINK_SMS_DATABASE: '/state/sms.db', LINK_SMS_WORKER: '/app/worker.py' };
  assert.deepEqual(smsOptions(env), ['--sms-database', '/state/sms.db', '--sms-worker', '/app/worker.py']);
  for (const bad of [
    { ...env, LINK_SMS_DATABASE: '' }, { ...env, LINK_SMS_WORKER: '' },
    { ...env, LINK_SMS_DATABASE: 'sms.db' }, { ...env, LINK_SMS_WORKER: 'worker.py' },
    { ...env, LINK_SMS_DATABASE: env.LINK_DATABASE },
  ]) assert.throws(() => smsOptions(bad), /SMS/);
});

test('relay child allowlist carries capture configuration without service credentials', () => {
  assert.deepEqual(relayEnvironment({ PATH: '/bin', LINK_DIRECTORY_KEY_FILE: '/private/key',
    AWS_SECRET_ACCESS_KEY: 'never-forward', LINK_SMS_DATABASE: '/state/sms.db' }), { PATH: '/bin' });
  const capture = { GSM_LINK_RELAY_CAPTURE_FILE: '/private/test.lcap',
    GSM_LINK_RELAY_CAPTURE_PAIR: '700001,700005', GSM_LINK_RELAY_CAPTURE_SECONDS: '600',
    GSM_LINK_RELAY_CAPTURE_MIB: '32' };
  assert.deepEqual(relayEnvironment({ PATH: '/bin', ...capture,
    LINK_DIRECTORY_KEY_FILE: '/private/key' }), { PATH: '/bin', ...capture });
  assert.deepEqual(relayEnvironment({ PATH: '/bin', GSM_LINK_RELAY_CAPTURE_FILE: '' }), { PATH: '/bin' });
});
