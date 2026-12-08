import { expect, it, vi } from 'vitest'
vi.mock('electron', () => ({ autoUpdater: {} }))
import { NsisStrategy } from './nsis-client'

it('downloads and validates before stopping backend, then hands off to NSIS', async () => {
  const order: string[] = []

  const updater = { on: vi.fn(), removeListener: vi.fn(),
    checkForUpdates: vi.fn(async () => ({ isUpdateAvailable: true, updateInfo: { version: '1.2.3-nightly.2', files: [{ url: 'Preview.exe' }] } })),
    downloadUpdate: vi.fn(async () => { order.push('download');

 return ['Preview.exe'] }),
    quitAndInstall: vi.fn(() => { order.push('install') }) }

  const strategy = new NsisStrategy({ updater, appVersion: '1.2.3-nightly.1', channel: 'nightly',
    beforeInstall: async () => { order.push('stop') }, onInstallFailure: vi.fn(), emitProgress: vi.fn() })

  await strategy.apply()
  expect(order).toEqual(['download', 'stop', 'install'])
  expect(updater.quitAndInstall).toHaveBeenCalledWith(false, true)
})

it('rejects redirected artifact paths and wrong-channel manifests before download', async () => {
  const updater = { on: vi.fn(), removeListener: vi.fn(),
    checkForUpdates: vi.fn(async () => ({ isUpdateAvailable: true, updateInfo: { version: '1.2.3-nightly.2', files: [{ url: '../../upstream.exe' }] } })),
    downloadUpdate: vi.fn(), quitAndInstall: vi.fn() }

  const stop = vi.fn()

  const strategy = new NsisStrategy({ updater, appVersion: '1.2.3-nightly.1', channel: 'nightly',
    beforeInstall: stop, onInstallFailure: vi.fn(), emitProgress: vi.fn() })

  await expect(strategy.apply()).rejects.toThrow('distribution')
  expect(updater.downloadUpdate).not.toHaveBeenCalled()
  expect(stop).not.toHaveBeenCalled()
})
