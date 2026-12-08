import electronUpdater, { type AppUpdater } from 'electron-updater'

import type { DistributionConfig } from '../../distribution.cjs'

import { configureDistributionUpdater, validateDistributionUpdate } from './distribution-policy'
import { applyPackagedHandoff } from './packaged-handoff'

import type { UpdaterApplyResultWire, UpdaterStatusWire, UpdaterStrategy } from './index'

export interface NsisDeps {
  channel: string
  appVersion: string
  beforeInstall: () => Promise<void>
  onInstallFailure: () => Promise<void>
  emitProgress: (progress: { stage: string; message: string; percent: number | null }) => void
}
interface NsisNativeUpdater {
  checkForUpdates: () => Promise<{ isUpdateAvailable: boolean; updateInfo: { version: string; files: { url: string }[] } } | null>
  downloadUpdate: () => Promise<string[]>
  quitAndInstall: (silent?: boolean, runAfter?: boolean) => void
}

export class NsisStrategy implements UpdaterStrategy {
  readonly mechanism = 'electron-updater' as const
  private applying = false
  constructor(private readonly deps: NsisDeps & { updater: NsisNativeUpdater }) {}

  async check(): Promise<UpdaterStatusWire> {
    const result = await this.deps.updater.checkForUpdates()

    if (!result) {throw new Error('The Windows updater is not active for this app')}
    validateDistributionUpdate(result.updateInfo, this.deps.channel)

    return { supported: true, mechanism: this.mechanism, currentVersion: this.deps.appVersion,
      channel: this.deps.channel, latestTag: `v${result.updateInfo.version}`,
      updateAvailable: result.isUpdateAvailable, fetchedAt: Date.now() }
  }

  async apply(): Promise<UpdaterApplyResultWire> {
    if (this.applying) {throw new Error('An update is already in progress')}
    this.applying = true

    try {
      return await applyPackagedHandoff({ teardown: this.deps.beforeInstall, restore: this.deps.onInstallFailure,
        emitProgress: this.deps.emitProgress }, async stop => {
        if (!(await this.check()).updateAvailable) {return { ok: true, mechanism: this.mechanism }}
        // NsisUpdater validates the installer signature before downloadUpdate resolves.
        await this.deps.updater.downloadUpdate()
        await stop()
        this.deps.updater.quitAndInstall(false, true)

        return { ok: true, mechanism: this.mechanism, bundled: true, handedOff: true }
      })
    } finally {
      this.applying = false
    }
  }
}

export function createNsisStrategy(deps: NsisDeps & { distribution: DistributionConfig }): NsisStrategy {
  const updater: AppUpdater = new electronUpdater.NsisUpdater()
  configureDistributionUpdater(updater, deps.distribution)
  updater.disableWebInstaller = true

  return new NsisStrategy({ ...deps, updater })
}
