import { execFileSync } from 'node:child_process';
import { mkdir, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { assertReleasePolicy } from './policy.mjs';
import { hour, loadFeed, maxMetadataBytes, readMetadataBytes, renew, selectTargets, verifyRenewal } from './renew.mjs';

const repository = 'VairavanK/Sena-Updates';
const branch = 'refs/heads/main';
const rawBase = 'https://raw.githubusercontent.com/' + repository + '/main/metadata/';
const metadataDirectory = 'metadata';

function git(...args) {
  try {
    return execFileSync('git', args, { encoding: 'utf8', timeout: 30_000, stdio: ['ignore', 'pipe', 'pipe'] }).trim();
  } catch (error) {
    const action = args[0];
    const hint = action === 'push' ? ' Check branch permissions or concurrent publication, then start a fresh run.' : '';
    throw new Error('Git ' + action + ' failed (' + (error.signal ?? error.status ?? 'process error') + ').' + hint);
  }
}

function checkCheckout() {
  const origin = 'https://github.com/' + repository;
  if (process.env.GITHUB_ACTIONS !== 'true' || process.env.GITHUB_REPOSITORY !== repository ||
      process.env.GITHUB_REF !== branch || ![origin, origin + '.git'].includes(git('remote', 'get-url', 'origin')) ||
      ![origin, origin + '.git'].includes(git('remote', 'get-url', '--push', 'origin'))) {
    throw new Error('Renewal requires the fixed Sena-Updates main checkout');
  }
  if (git('status', '--porcelain', '--untracked-files=no') ||
      git('status', '--porcelain', '--untracked-files=all', '--', metadataDirectory)) {
    throw new Error('Renewal requires a clean checkout');
  }
}

function assertRemoteTip(expected) {
  if (git('ls-remote', '--exit-code', 'origin', branch) !== expected + '\t' + branch) {
    throw new Error('Sena-Updates main moved during renewal. Start a new run from current main.');
  }
}

function commitAndPush(name, message, expectedTip) {
  const path = metadataDirectory + '/' + name;
  git('add', '--', path);
  if (git('diff', '--cached', '--name-only') !== path) throw new Error('Unexpected paths staged for renewal');
  git('commit', '-m', message);
  if (git('rev-parse', 'HEAD^') !== expectedTip) throw new Error('Renewal commit has an unexpected parent');
  assertRemoteTip(expectedTip);
  git('push', 'origin', 'HEAD:' + branch);
  return git('rev-parse', 'HEAD');
}

async function rawMatches({ name, bytes }) {
  const response = await fetch(rawBase + name, {
    redirect: 'error', credentials: 'omit', cache: 'no-store', signal: AbortSignal.timeout(8000),
    headers: { 'Accept-Encoding': 'identity' },
  });
  if (response.status !== 200 || !response.body ||
      (response.headers.has('content-length') && Number(response.headers.get('content-length')) !== bytes.length)) {
    await response.body?.cancel();
    return false;
  }
  let offset = 0;
  for await (const part of response.body) {
    const end = offset + part.length;
    if (end > maxMetadataBytes || end > bytes.length || !bytes.subarray(offset, end).equals(part)) return false;
    offset = end;
  }
  return offset === bytes.length;
}

async function awaitRaw(record) {
  const deadline = performance.now() + 330_000;
  do {
    try {
      if (await rawMatches(record)) return;
    } catch {
      // Transport failures can clear during the bounded propagation window.
    }
    await delay(8000);
  } while (performance.now() < deadline);
  throw new Error('Anonymous GitHub raw bytes did not match ' + record.name + '. Check propagation and remote main.');
}

function report(record, role) {
  console.log(role + ' v' + record.metadata.signed.version + ' expires ' + new Date(record.expiresAt).toISOString());
}

async function main(action) {
  const timestampKey = process.env.SENA_TIMESTAMP_SIGNING_KEY;
  const snapshotKey = process.env.SENA_SNAPSHOT_SIGNING_KEY;
  delete process.env.SENA_TIMESTAMP_SIGNING_KEY;
  delete process.env.SENA_SNAPSHOT_SIGNING_KEY;
  if (!['sign', 'publish'].includes(action) || !process.env.RUNNER_TEMP) throw new Error('Use the hosted renewal workflow');

  checkCheckout();
  const output = join(process.env.RUNNER_TEMP, 'sena-renewal');
  const tip = git('rev-parse', 'HEAD');
  assertRemoteTip(tip);
  const now = Date.now();
  const feed = await loadFeed({ directory: metadataDirectory, now, allowExpiredTargets: true });
  const selection = { directory: metadataDirectory, now, authorizeTargets: assertReleasePolicy };
  const targets = await selectTargets(feed, selection);
  if (action === 'sign') {
    report(feed.root, 'Root');
    report(targets, 'Offline targets');
    if (Math.min(feed.root.expiresAt, targets.expiresAt) - now <= 7 * 24 * hour) {
      console.log('::warning::Offline root or targets expires within 7 days. Arrange offline renewal now.');
    }
    const plan = await renew({
      ...selection, timestampKey, snapshotKey, force: process.env.SENA_FORCE_RENEWAL === 'true',
    });
    if (!plan.timestamp) {
      report(feed.timestamp, 'Current timestamp');
      report(feed.snapshot, 'Current snapshot');
      console.log('Metadata remains fresh. No commit required.');
      return;
    }
    await mkdir(output);
    await writeFile(join(output, 'timestamp.json'), plan.timestamp, { flag: 'wx' });
    if (plan.snapshot) {
      await writeFile(join(output, 'snapshot.json'), plan.snapshot.bytes, { flag: 'wx' });
      await writeFile(join(output, 'snapshot-name'), plan.snapshot.name, { flag: 'wx' });
    }
    await writeFile(join(output, 'base'), tip, { flag: 'wx' });
    return;
  }

  let base;
  try {
    base = (await readMetadataBytes(join(output, 'base'))).toString('ascii');
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
    await Promise.all([...feed.roots, feed.targets, feed.snapshot, feed.timestamp].map(awaitRaw));
    assertRemoteTip(tip);
    console.log('Verified anonymous raw metadata at ' + tip);
    return;
  }
  if (base !== tip) throw new Error('The approved publication base changed');
  const timestamp = await readMetadataBytes(join(output, 'timestamp.json'));
  let snapshotName;
  try {
    snapshotName = (await readMetadataBytes(join(output, 'snapshot-name'))).toString('ascii');
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
  }
  const snapshot = snapshotName
    ? { name: snapshotName, bytes: await readMetadataBytes(join(output, 'snapshot.json')) }
    : null;
  const prepared = verifyRenewal(feed, { timestamp, snapshot }, now, targets);

  git('config', 'user.name', 'github-actions[bot]');
  git('config', 'user.email', '41898282+github-actions[bot]@users.noreply.github.com');
  let expectedTip = tip;
  if (snapshot) {
    await writeFile(join(metadataDirectory, prepared.snapshot.name), prepared.snapshot.bytes, { flag: 'wx' });
    expectedTip = commitAndPush(prepared.snapshot.name, 'Publish immutable snapshot ' + prepared.snapshot.name, tip);
  }
  const linkedRecords = [...feed.roots, targets, prepared.snapshot];
  await Promise.all(linkedRecords.map(awaitRaw));

  await writeFile(join(metadataDirectory, 'timestamp.json'), prepared.timestamp.bytes);
  expectedTip = commitAndPush('timestamp.json', 'Renew Sena TUF timestamp', expectedTip);
  console.log('Updated main to ' + expectedTip + '. Waiting for anonymous readback from the shipped raw URL.');
  await Promise.all([prepared.timestamp, ...linkedRecords].map(awaitRaw));
  assertRemoteTip(expectedTip);
  report(prepared.snapshot, 'Published snapshot');
  report(prepared.timestamp, 'Published timestamp');
  console.log('Verified anonymous raw metadata at ' + expectedTip);
}

main(process.argv[2]).catch(error => {
  console.error(error.message.split('\n')[0]);
  process.exitCode = 1;
});
