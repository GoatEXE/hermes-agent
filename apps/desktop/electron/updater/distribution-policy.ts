import type { AppUpdater } from 'electron-updater'

import type { DistributionConfig } from '../../distribution.cjs'
import policy from '../../distribution.cjs'

export function validateDistributionUpdate(info: { version: string; files: { url: string }[]; tag?: string }, channel: string): void {
  const escaped = channel.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')

  if (!new RegExp(`^\\d+\\.\\d+\\.\\d+-${escaped}\\.[1-9]\\d*$`).test(info.version) ||
      (info.tag !== undefined && info.tag !== `v${info.version}`) || !info.files.length ||
      info.files.some(file => !/^[A-Za-z0-9][A-Za-z0-9._+-]*$/.test(file.url))) {
    throw new Error('Invalid distribution update identity or artifact path')
  }
}

export function configureDistributionUpdater(updater: AppUpdater, distribution: DistributionConfig): void {
  policy.validateDistribution(distribution)

  if (!distribution.requireSignatures) {throw new Error('Unsigned distribution previews require manual updates')}
  updater.setFeedURL(policy.distributionProvider(distribution))
  updater.channel = distribution.channel
  updater.allowPrerelease = true
  updater.allowDowngrade = false
  updater.autoDownload = false
  updater.autoInstallOnAppQuit = false
  updater.autoRunAppAfterInstall = true
}
