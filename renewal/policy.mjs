import { isDeepStrictEqual } from 'node:util';

export const bootstrapDigest = '2cebd4bbab4e3ca13e4904dc0dd0ef04223463f5fc54c3b295e7d09daedf2329';
export const approvedTarget = {
  length: 176066006,
  hashes: { sha256: 'f2807573bb24514f4b88852ca0cea5d7a484e3ba6259d6c77d164816deff1627' },
  custom: {
    product: 'Sena', sku: 'sena-windows-x64', channel: 'pilot', platform: 'win32', arch: 'x64',
    release: 288, version: '2.8.8', buildId: 'e748bba8ca5bff64',
    minProtocol: 1, maxProtocol: 1, minExtensionVersion: '2.8.4', maxExtensionVersion: '2.8.4',
  },
};

export function assertReleasePolicy({ root, targets }) {
  if (root.bootstrapDigest !== bootstrapDigest) throw new Error('Bootstrap root differs from the reviewed shipping root');
  if (!isDeepStrictEqual(targets.metadata.signed.toJSON().targets, { 'windows-x64.exe': approvedTarget })) {
    throw new Error('Installer authorization differs from the exact approved release. Review and update policy offline.');
  }
}
