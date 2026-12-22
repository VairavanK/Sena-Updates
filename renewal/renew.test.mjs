import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { mkdir, mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { canonicalize } from '@tufjs/canonical-json';
import { approvedTarget } from './policy.mjs';
import { hour, loadFeed, renew, verifyRenewal } from './renew.mjs';

const now = Date.parse('2026-12-22T05:00:00Z');
const roles = ['root', 'targets', 'snapshot', 'timestamp'];
const digest = bytes => createHash('sha256').update(bytes).digest('hex');

function keypair() {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const { x } = publicKey.export({ format: 'jwk' });
  const publicData = { keytype: 'ed25519', scheme: 'ed25519', keyval: { public: Buffer.from(x, 'base64url').toString('hex') } };
  return { privateKey, publicData, id: digest(canonicalize(publicData)) };
}

function envelope(role, version, expiresIn, fields, keys) {
  const signed = {
    _type: role, version, spec_version: '1.0.31', expires: new Date(now + expiresIn * hour).toISOString(), ...fields,
  };
  const signatures = keys.map(({ id, privateKey }) => ({
    keyid: id, sig: sign(null, Buffer.from(canonicalize(signed)), privateKey).toString('hex'),
  }));
  return Buffer.from(JSON.stringify({ signed, signatures }) + '\n');
}

function reference(bytes, version) {
  return { version, length: bytes.length, hashes: { sha256: digest(bytes) } };
}

async function fixture(t, { timestampHours = 60, snapshotHours = 168, targetsHours = 90 * 24, rotate = false } = {}) {
  const rootPath = dirname(fileURLToPath(import.meta.url));
  const fixtureParent = join(rootPath, 'node_modules');
  await mkdir(fixtureParent, { recursive: true });
  const directory = await mkdtemp(join(fixtureParent, 'renew-fixture-'));
  t.after(() => rm(directory, { recursive: true, force: true }));

  const original = Object.fromEntries(roles.map(role => [role, keypair()]));
  const current = rotate ? { ...original, snapshot: keypair(), timestamp: keypair() } : original;
  const root = (keys, version, expiresIn) => envelope('root', version, expiresIn, {
    consistent_snapshot: true,
    keys: Object.fromEntries(roles.map(role => [keys[role].id, keys[role].publicData])),
    roles: Object.fromEntries(roles.map(role => [role, { keyids: [keys[role].id], threshold: 1 }])),
  }, [original.root]);
  const write = (name, bytes) => writeFile(join(directory, name), bytes);
  const signTargets = (version, expiresIn, target = approvedTarget, key = current.targets) =>
    envelope('targets', version, expiresIn, { targets: { 'windows-x64.exe': target } }, [key]);
  const targets = signTargets(3, targetsHours);
  const snapshot = envelope('snapshot', 5, snapshotHours, { meta: { 'targets.json': reference(targets, 3) } }, [current.snapshot]);
  const timestamp = envelope('timestamp', 9, timestampHours,
    { meta: { 'snapshot.json': reference(snapshot, 5) } }, [current.timestamp]);
  await Promise.all([
    write('1.root.json', root(original, 1, rotate ? -1 : 9000)),
    ...(rotate ? [write('2.root.json', root(current, 2, 9000))] : []),
    write('3.targets.json', targets), write('5.snapshot.json', snapshot), write('timestamp.json', timestamp),
  ]);
  return { directory, write, signTargets, timestamp, original, options: {
    directory, now, timestampKey: current.timestamp.privateKey, snapshotKey: current.snapshot.privateKey,
  } };
}

test('a healthy day is a no-op, while force signs only a timestamp when the linked snapshot is fresh', async t => {
  const { directory, options, timestamp } = await fixture(t);
  assert.deepEqual(await renew(options), { timestamp: null, snapshot: null });
  const plan = await renew({ ...options, force: true });
  assert.equal(plan.snapshot, null);
  const checked = verifyRenewal(await loadFeed(options), plan, now);
  assert.equal(checked.timestamp.metadata.signed.version, 10);
  assert.equal(checked.timestamp.expiresAt, now + 72 * hour);
  assert.deepEqual(await readFile(join(directory, 'timestamp.json')), timestamp);
  assert.equal((await readdir(directory)).length, 4);
});

test('48-hour freshness boundary tolerates a daily run and permits one missed run', async t => {
  const { options } = await fixture(t, { timestampHours: 48 });
  assert.deepEqual(await renew({ ...options, now: now - 1 }), { timestamp: null, snapshot: null });
  assert.ok((await renew(options)).timestamp);
});

test('renews expired online roles through a rotated root and skips an occupied orphan snapshot number', async t => {
  const { options, write, original } = await fixture(t, { timestampHours: -2, snapshotHours: -1, rotate: true });
  await write('7.snapshot.json', 'previous unlinked snapshot');
  const plan = await renew({
    ...options,
    timestampKey: options.timestampKey.export({ format: 'der', type: 'pkcs8' }).toString('base64'),
    snapshotKey: options.snapshotKey.export({ format: 'der', type: 'pkcs8' }).toString('base64'),
  });
  assert.equal(plan.snapshot.name, '8.snapshot.json');
  assert.equal(JSON.parse(plan.snapshot.bytes).signed.expires, new Date(now + 168 * hour).toISOString());
  assert.equal(verifyRenewal(await loadFeed(options), plan, now).timestamp.metadata.signed.version, 10);
  await assert.rejects(renew({ ...options, snapshotKey: original.snapshot.privateKey }), /authorization/u);
});

test('caps metadata by offline authorization and stops within 48 hours of expiry', async t => {
  const { options } = await fixture(t, { snapshotHours: 55, timestampHours: 45, targetsHours: 55 });
  const plan = await renew(options);
  assert.equal(JSON.parse(plan.timestamp).signed.expires, new Date(now + 55 * hour).toISOString());
  assert.equal(JSON.parse(plan.snapshot.bytes).signed.expires, new Date(now + 55 * hour).toISOString());
  await assert.rejects(renew({ ...options, now: now + 7 * hour }), /within 48 hours/u);
});

test('accepts an authorized newer target after expiry and fails closed for a pending target with changed contents', async t => {
  const { options, write, signTargets } = await fixture(t, { timestampHours: -3, snapshotHours: -2, targetsHours: -1 });
  await assert.rejects(loadFeed(options), /Targets expired/u);
  await assert.rejects(renew(options), /Targets expired/u);
  await write('4.targets.json', signTargets(4, 90 * 24));
  const plan = await renew(options);
  assert.equal(JSON.parse(plan.snapshot.bytes).signed.meta['targets.json'].version, 4);
  await write('5.targets.json', signTargets(5, 90 * 24, { ...approvedTarget, length: 203503535 }));
  await assert.rejects(renew(options), /change the installer/u);
});

test('rejects modified linked bytes even when the signatures still match the parsed metadata', async t => {
  const { directory, options, write } = await fixture(t);
  const bytes = await readFile(join(directory, '3.targets.json'));
  await write('3.targets.json', Buffer.concat([bytes, Buffer.from(' ')]));
  await assert.rejects(renew(options), /bytes do not match signed reference/u);
  await write('3.targets.json', Buffer.alloc(64 * 1024 + 1));
  await assert.rejects(renew(options), /Invalid metadata file/u);
});

test('recovers through a signed expired orphan and still rejects a forged orphan', async t => {
  const { options, write, signTargets } = await fixture(t, { timestampHours: -3, snapshotHours: -2, targetsHours: -2 });
  await write('4.targets.json', signTargets(4, 0));
  await assert.rejects(renew(options), /Targets expired/u);
  await write('5.targets.json', signTargets(5, 90 * 24));

  const plan = await renew(options);
  assert.equal(JSON.parse(plan.snapshot.bytes).signed.meta['targets.json'].version, 5);

  await write('6.targets.json', signTargets(6, 0));
  await assert.rejects(renew(options), /Targets expired/u);
  await write('6.targets.json', signTargets(6, 90 * 24));
  await write('4.targets.json', Buffer.from('invalid metadata'));
  await assert.rejects(renew(options), SyntaxError);
  await write('4.targets.json', signTargets(4, 0, approvedTarget, keypair()));
  await assert.rejects(renew(options), /targets was signed by 0\/1 keys/u);
});

test('applies the reviewed installer policy to the newest signed target', async t => {
  const { options, write, signTargets } = await fixture(t);
  const nextTarget = {
    ...approvedTarget,
    length: 203503535,
    custom: { ...approvedTarget.custom, version: '2.8.7', release: 287 },
  };
  const authorizeTargets = ({ targets }) => {
    assert.deepEqual(targets.metadata.signed.toJSON().targets['windows-x64.exe'], nextTarget,
      'Installer differs from reviewed policy');
  };
  await write('4.targets.json', signTargets(4, 90 * 24));
  await write('5.targets.json', signTargets(5, 90 * 24, nextTarget));
  const plan = await renew({ ...options, authorizeTargets });
  assert.equal(JSON.parse(plan.snapshot.bytes).signed.meta['targets.json'].version, 5);

  await write('6.targets.json', signTargets(6, 90 * 24));
  await assert.rejects(renew({ ...options, authorizeTargets }), /differs from reviewed policy/u);
});
