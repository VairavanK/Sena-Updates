import { isDeepStrictEqual } from 'node:util';

export const bootstrapDigest = '2cebd4bbab4e3ca13e4904dc0dd0ef04223463f5fc54c3b295e7d09daedf2329';
export const approvedTarget = {
  length: 203503534,
  hashes: { sha256: '8852d72ac41efc2dd71b189e7e3dd17487c9bdc3072de7b12bccce206a1a10a5' },
  custom: {
    product: 'Sena', sku: 'sena-windows-x64', channel: 'pilot', platform: 'win32', arch: 'x64',
    release: 286, version: '2.8.6', buildId: '9db4894976d8b44d',
    minProtocol: 1, maxProtocol: 1, minExtensionVersion: '2.8.4', maxExtensionVersion: '2.8.4',
  },
};

export function assertReleasePolicy({ root, targets }) {
  if (root.bootstrapDigest !== bootstrapDigest) throw new Error('Bootstrap root differs from the reviewed shipping root');
  if (!isDeepStrictEqual(targets.metadata.signed.toJSON().targets, { 'windows-x64.exe': approvedTarget })) {
    throw new Error('Installer authorization differs from the exact approved release. Review and update policy offline.');
  }
}
