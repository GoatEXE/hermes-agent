import { describe, expect, it, vi } from 'vitest'
vi.mock('electron', () => ({ autoUpdater: {} }))
import type { ReleaseDistribution } from '../../distribution.cjs'

import { createDistributionStrategy, parseReleaseDistribution } from './distribution-client'

const metadata: ReleaseDistribution = {
  config: { schemaVersion: 1, type: 'github-releases', repository: 'Example/preview', channel: 'nightly',
    requireSignatures: true,
    identity: { appId: 'com.example.preview', displayName: 'Example Preview', appNamePascal: 'ExamplePreview',
      artifactNamePascal: 'ExamplePreview', windowsExecutableName: 'example-preview', cliName: 'example-preview' },
    isolation: { dataDirSuffix: '-example-preview' } },
  configSha256: 'a'.repeat(64), format: 'nsis', signingStatus: 'required'
}

const deps = { channel: 'stable', light: false, feedBaseUrl: 'https://upstream.invalid',
  appVersion: '1.2.3-nightly.1', log: vi.fn(), beforeInstall: vi.fn(), onInstallFailure: vi.fn(), emitProgress: vi.fn() }

describe('explicit distribution update owner', () => {
  it('dispatches Windows NSIS to the Windows client with no override or channel fallback', () => {
    const nsis = vi.fn(() => ({ mechanism: 'electron-updater' as const, check: vi.fn(), apply: vi.fn() }))
    const mac = vi.fn()
    createDistributionStrategy(metadata, 'win32', deps, { nsis, mac })
    expect(nsis).toHaveBeenCalledWith(expect.objectContaining({ feedBaseUrl: '', channel: 'nightly', distribution: metadata.config }))
    expect(mac).not.toHaveBeenCalled()
  })
  it.each(['win32', 'darwin'] as const)('keeps unsigned %s preview manual even with a self-update stamp', async platform => {
    const strategy = createDistributionStrategy({ ...metadata,
      config: { ...metadata.config, requireSignatures: false }, signingStatus: 'unsigned-manual-preview' }, platform, deps)

    await expect(strategy.check()).resolves.toMatchObject({ supported: false })
    await expect(strategy.apply()).resolves.toMatchObject({ manual: true })
  })
  it('keeps portable Windows ZIP manual while signed Mac ZIP uses MacUpdater', () => {
    const mac = vi.fn(() => ({ mechanism: 'electron-updater' as const, check: vi.fn(), apply: vi.fn() }))
    const nsis = vi.fn()
    expect(createDistributionStrategy({ ...metadata, format: 'zip' }, 'win32', deps).mechanism).toBe('external')
    createDistributionStrategy({ ...metadata, format: 'zip' }, 'darwin', deps, { mac, nsis })
    expect(mac).toHaveBeenCalled()
    expect(nsis).not.toHaveBeenCalled()
  })
  it.each(['AppImage', 'deb'] as const)('keeps Linux %s external even when signatures are required', async format => {
    const release = { ...metadata, format }
    expect(parseReleaseDistribution({ releaseDistribution: release })).toEqual(release)
    const nsis = vi.fn()
    const mac = vi.fn()
    const strategy = createDistributionStrategy(release, 'linux', deps, { nsis, mac })
    expect(strategy.mechanism).toBe('external')
    await expect(strategy.check()).resolves.toMatchObject({ supported: false })
    await expect(strategy.apply()).resolves.toMatchObject({ manual: true })
    expect(nsis).not.toHaveBeenCalled()
    expect(mac).not.toHaveBeenCalled()
  })
  it('rejects malformed claimed distribution instead of silently using the official update path', () => {
    expect(() => parseReleaseDistribution({ releaseDistribution: { ...metadata, config: { ...metadata.config, feedUrl: 'https://upstream.invalid' } } })).toThrow()
    expect(() => parseReleaseDistribution({ releaseDistribution: { ...metadata, configSha256: 'bad' } })).toThrow()
    expect(parseReleaseDistribution({})).toBeNull()
  })
})
