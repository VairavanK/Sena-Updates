import { createHash, createPrivateKey, createPublicKey, sign } from 'node:crypto';
import { lstat, open, readdir } from 'node:fs/promises';
import { join } from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import { canonicalize } from '@tufjs/canonical-json';
import { Metadata, Signature } from '@tufjs/models';

export const maxMetadataBytes = 64 * 1024;
export const hour = 60 * 60 * 1000;
const timestampLifetime = 72 * hour;
const snapshotLifetime = 7 * 24 * hour;
const renewAt = 48 * hour;
const roles = ['root', 'snapshot', 'targets', 'timestamp'];
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const isDigest = value => typeof value === 'string' && /^[a-f0-9]{64}$/u.test(value);
const isVersion = value => Number.isSafeInteger(value) && value > 0;
const sameKeys = (object, keys) => object && Object.keys(object).length === keys.length &&
  keys.every(key => Object.hasOwn(object, key));

export async function readMetadataBytes(path) {
  const file = await lstat(path);
  if (!file.isFile() || file.size < 1 || file.size > maxMetadataBytes) {
    throw new Error('Invalid metadata file: ' + path);
  }

  const handle = await open(path);
  try {
    const bytes = Buffer.alloc(maxMetadataBytes + 1);
    const { bytesRead } = await handle.read(bytes);
    if (bytesRead !== file.size) throw new Error('Metadata changed while reading: ' + path);
    return bytes.subarray(0, bytesRead);
  } finally {
    await handle.close();
  }
}

function decode(name, role, bytes, version) {
  const value = JSON.parse(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes));
  const metadata = Metadata.fromJSON(role, value);
  const expiresAt = Date.parse(metadata.signed.expires);
  if (!isVersion(metadata.signed.version) || (version !== undefined && metadata.signed.version !== version) ||
      !Number.isFinite(expiresAt)) {
    throw new Error('Invalid metadata version or expiration: ' + name);
  }
  return { name, bytes, metadata, expiresAt };
}

function verifyRoot(root, previous) {
  const { consistentSnapshot, roles: rootRoles, keys } = root.metadata.signed;
  if (!consistentSnapshot || !sameKeys(rootRoles, roles)) throw new Error('Unexpected root role set or snapshot mode');
  for (const { keyIDs, threshold } of Object.values(rootRoles)) {
    if (!isVersion(threshold) || new Set(keyIDs).size !== keyIDs.length || threshold > keyIDs.length ||
        !keyIDs.every(id => isDigest(id) && Object.hasOwn(keys, id))) {
      throw new Error('Invalid root role authorization');
    }
  }
  previous?.metadata.verifyDelegate('root', root.metadata);
  root.metadata.verifyDelegate('root', root.metadata);
}

export function referenceFor({ bytes, metadata }) {
  return { version: metadata.signed.version, length: bytes.length, hashes: { sha256: digest(bytes) } };
}

function linkedReference(parent, role) {
  const name = role + '.json';
  const { meta } = parent.metadata.signed.toJSON();
  const entry = meta?.[name];
  if (!sameKeys(meta, [name]) || !isVersion(entry?.version) || !isVersion(entry.length) ||
      entry.length > maxMetadataBytes || !sameKeys(entry.hashes, ['sha256']) || !isDigest(entry.hashes.sha256)) {
    throw new Error('Invalid signed reference to ' + name);
  }
  return entry;
}

function verifyLinked(root, parent, child, role) {
  const expected = linkedReference(parent, role);
  const actual = referenceFor(child);
  if (actual.version !== expected.version || actual.length !== expected.length ||
      actual.hashes.sha256 !== expected.hashes.sha256) {
    throw new Error('Metadata bytes do not match signed reference: ' + child.name);
  }
  root.metadata.verifyDelegate(role, child.metadata);
}

function verifyTargets(targets, now, allowExpired = false) {
  const signed = targets.metadata.signed.toJSON();
  if (Object.hasOwn(signed, 'delegations') || !sameKeys(signed.targets, ['windows-x64.exe'])) {
    throw new Error('Unexpected targets or delegations');
  }
  if (!allowExpired && targets.expiresAt <= now) throw new Error('Targets expired. Sign a fresh installer authorization offline.');
}

const metadataFile = /^([1-9][0-9]*)\.(root|snapshot|targets)\.json$/u;

export async function loadFeed({ directory, now = Date.now(), allowExpiredTargets = false }) {
  if (!Number.isSafeInteger(now)) throw new Error('Invalid renewal clock');
  const inventory = { root: [], snapshot: [], targets: [] };
  for (const name of await readdir(directory)) {
    if (name === 'timestamp.json') continue;
    const match = metadataFile.exec(name);
    const version = Number(match?.[1]);
    if (!isVersion(version)) throw new Error('Unexpected metadata path: ' + name);
    inventory[match[2]].push(version);
  }
  inventory.root.sort((a, b) => a - b);
  if (!inventory.root.length || inventory.root.length > 33 ||
      inventory.root.some((version, index) => version !== index + 1)) {
    throw new Error('Incomplete or unsupported root history');
  }

  const read = async (name, role, version) => decode(name, role, await readMetadataBytes(join(directory, name)), version);
  let root;
  const roots = [];
  for (const version of inventory.root) {
    const next = await read(version + '.root.json', 'root', version);
    verifyRoot(next, root);
    roots.push(next);
    root = next;
  }
  root.bootstrapDigest = digest(roots[0].bytes);
  if (root.expiresAt <= now) throw new Error('Root expired. Use the offline root recovery procedure.');

  const timestamp = await read('timestamp.json', 'timestamp');
  root.metadata.verifyDelegate('timestamp', timestamp.metadata);
  const snapshotVersion = linkedReference(timestamp, 'snapshot').version;
  const snapshot = await read(snapshotVersion + '.snapshot.json', 'snapshot', snapshotVersion);
  verifyLinked(root, timestamp, snapshot, 'snapshot');
  const targetsVersion = linkedReference(snapshot, 'targets').version;
  const targets = await read(targetsVersion + '.targets.json', 'targets', targetsVersion);
  verifyLinked(root, snapshot, targets, 'targets');
  verifyTargets(targets, now, allowExpiredTargets);
  return { root, roots, timestamp, snapshot, targets, inventory };
}

export async function selectTargets(feed, { directory, now, authorizeTargets }) {
  const { root, inventory, targets } = feed;
  const current = targets.metadata.signed.version;
  let selected = targets;
  for (const version of inventory.targets.filter(version => version > current).sort((a, b) => a - b)) {
    const name = version + '.targets.json';
    const candidate = decode(name, 'targets', await readMetadataBytes(join(directory, name)), version);
    root.metadata.verifyDelegate('targets', candidate.metadata);
    // Authenticate unlinked history before applying current policy to the newest authorization.
    verifyTargets(candidate, now, true);
    selected = candidate;
  }
  verifyTargets(selected, now);
  if (authorizeTargets) {
    authorizeTargets({ root, targets: selected });
  } else if (!isDeepStrictEqual(selected.metadata.signed.toJSON().targets, targets.metadata.signed.toJSON().targets)) {
    throw new Error('Pending targets change the installer authorization');
  }
  return selected;
}

function onlineKey(input, role, root) {
  let privateKey;
  if (input?.type === 'private') {
    privateKey = input;
  } else {
    const der = typeof input === 'string' && /^[A-Za-z0-9+/]+={0,2}$/u.test(input) ?
      Buffer.from(input, 'base64') : Buffer.isBuffer(input) ? Buffer.from(input) : null;
    try {
      privateKey = createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
    } catch {
      throw new Error('Missing or invalid ' + role + ' signing key');
    } finally {
      der?.fill(0);
    }
  }
  if (privateKey.asymmetricKeyType !== 'ed25519') throw new Error('Wrong key type for ' + role);
  const { x } = createPublicKey(privateKey).export({ format: 'jwk' });
  const publicHex = Buffer.from(x, 'base64url').toString('hex');
  const key = { keytype: 'ed25519', scheme: 'ed25519', keyval: { public: publicHex } };
  const keyID = digest(canonicalize(key));
  const { roles: rootRoles, keys } = root.metadata.signed;
  const authorization = rootRoles[role];
  const appearsInOtherRole = roles.some(other => other !== role &&
    rootRoles[other].keyIDs.some(id => keys[id].keyVal.public?.toLowerCase() === publicHex));
  if (authorization.threshold !== 1 || !authorization.keyIDs.includes(keyID) || appearsInOtherRole) {
    throw new Error('Signing key lacks exclusive authorization for ' + role);
  }
  return { keyID, privateKey };
}

function signedRole(role, version, expiresAt, child, key, root) {
  if (!isVersion(version)) throw new Error('Version limit reached for ' + role);
  const name = role === 'timestamp' ? 'timestamp.json' : version + '.snapshot.json';
  const childName = role === 'timestamp' ? 'snapshot.json' : 'targets.json';
  const metadata = Metadata.fromJSON(role, {
    signed: {
      _type: role, spec_version: '1.0.31', version, expires: new Date(expiresAt).toISOString(),
      meta: { [childName]: referenceFor(child) },
    },
    signatures: [],
  });
  metadata.sign(bytes => new Signature({ keyID: key.keyID, sig: sign(null, bytes, key.privateKey).toString('hex') }));
  const bytes = Buffer.from(JSON.stringify(metadata.toJSON()) + '\n');
  const record = { name, bytes, metadata, expiresAt };
  verifyLinked(root, record, child, role === 'timestamp' ? 'snapshot' : 'targets');
  root.metadata.verifyDelegate(role, metadata);
  return record;
}

export async function renew({ directory, timestampKey, snapshotKey, force = false, now = Date.now(), authorizeTargets }) {
  const feed = await loadFeed({ directory, now, allowExpiredTargets: true });
  const { root, timestamp, snapshot, inventory } = feed;
  const targets = await selectTargets(feed, { directory, now, authorizeTargets });
  const offlineUntil = Math.min(root.expiresAt, targets.expiresAt);
  if (offlineUntil - now <= renewAt) {
    throw new Error('Offline authorization expires within 48 hours. Renew the limiting targets or root role offline.');
  }
  const timestampSigner = onlineKey(timestampKey, 'timestamp', root);
  const snapshotSigner = onlineKey(snapshotKey, 'snapshot', root);
  const desiredTimestamp = Math.min(now + timestampLifetime, offlineUntil);
  const nextSnapshot = targets !== feed.targets ||
    snapshot.expiresAt < desiredTimestamp || snapshot.expiresAt - now < timestampLifetime ||
    snapshot.expiresAt > offlineUntil
    ? signedRole('snapshot', inventory.snapshot.reduce((highest, version) => Math.max(highest, version), 0) + 1,
      Math.min(now + snapshotLifetime, offlineUntil), targets, snapshotSigner, root)
    : null;
  if (!nextSnapshot && !force && timestamp.expiresAt - now > renewAt &&
      timestamp.expiresAt <= Math.min(snapshot.expiresAt, desiredTimestamp)) {
    return { timestamp: null, snapshot: null };
  }
  const nextTimestamp = signedRole('timestamp', timestamp.metadata.signed.version + 1,
    Math.min(desiredTimestamp, (nextSnapshot ?? snapshot).expiresAt), nextSnapshot ?? snapshot, timestampSigner, root);
  return { timestamp: nextTimestamp.bytes, snapshot: nextSnapshot && { name: nextSnapshot.name, bytes: nextSnapshot.bytes } };
}

export function verifyRenewal(feed, { timestamp, snapshot }, now, targets = feed.targets) {
  const { root, inventory } = feed;
  const nextTimestamp = decode('timestamp.json', 'timestamp', timestamp);
  root.metadata.verifyDelegate('timestamp', nextTimestamp.metadata);
  const nextSnapshot = snapshot
    ? decode(snapshot.name, 'snapshot', snapshot.bytes, linkedReference(nextTimestamp, 'snapshot').version)
    : feed.snapshot;
  const version = nextSnapshot.metadata.signed.version;
  const offlineUntil = Math.min(root.expiresAt, targets.expiresAt);
  if (nextTimestamp.metadata.signed.version !== feed.timestamp.metadata.signed.version + 1 ||
      nextTimestamp.expiresAt <= now || nextTimestamp.expiresAt > Math.min(now + timestampLifetime, offlineUntil, nextSnapshot.expiresAt) ||
      (snapshot && (nextSnapshot.name !== version + '.snapshot.json' ||
        inventory.snapshot.some(existing => existing >= version) ||
        nextSnapshot.expiresAt > Math.min(now + snapshotLifetime, offlineUntil)))) {
    throw new Error('Renewal exceeds its allowed versions or expiration');
  }
  verifyLinked(root, nextTimestamp, nextSnapshot, 'snapshot');
  verifyLinked(root, nextSnapshot, targets, 'targets');
  return { timestamp: nextTimestamp, snapshot: nextSnapshot };
}
