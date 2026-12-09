import policy, { type DistributionConfig, type ReleaseDistribution } from '../../distribution.cjs'

import type { ElectronUpdaterClientDeps } from './electron-updater-client'
import { ExternalStrategy } from './external'
import { createMacStrategy } from './mac-client'
import { createNsisStrategy } from './nsis-client'

import type { UpdaterStrategy } from './index'

export function parseReleaseDistribution(stamp: unknown): ReleaseDistribution | null {
  if (!stamp || typeof stamp !== 'object' || !('releaseDistribution' in stamp)) {return null}
  const value = stamp.releaseDistribution as ReleaseDistribution
  policy.validateDistribution(value?.config)

  if (!/^[a-f0-9]{64}$/.test(value.configSha256) || !['nsis', 'zip', 'dmg', 'AppImage', 'deb'].includes(value.format) ||
      value.signingStatus !== (value.config.requireSignatures ? 'required' : 'unsigned-manual-preview')) {
    throw new Error('Invalid release distribution metadata')
  }

  return value
}

interface DistributionFactories {
  nsis: (deps: ElectronUpdaterClientDeps & { distribution: DistributionConfig }) => UpdaterStrategy
  mac: (deps: ElectronUpdaterClientDeps & { distribution: DistributionConfig }) => UpdaterStrategy
}

export function createDistributionStrategy(
  metadata: ReleaseDistribution,
  platform: NodeJS.Platform,
  deps: ElectronUpdaterClientDeps,
  factories: DistributionFactories = { nsis: createNsisStrategy, mac: createMacStrategy }
): UpdaterStrategy {
  parseReleaseDistribution({ releaseDistribution: metadata })

  if (!metadata.config.requireSignatures || platform === 'linux' || (platform === 'win32' && metadata.format === 'zip')) {return new ExternalStrategy()}
  const factory = { win32: factories.nsis, darwin: factories.mac }[platform as 'win32' | 'darwin']

  if (!factory) {throw new Error('Unsupported distribution update platform')}

  return factory({ ...deps, channel: metadata.config.channel, feedBaseUrl: '', distribution: metadata.config })
}
