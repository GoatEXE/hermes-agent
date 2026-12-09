import { createRequire } from 'node:module'
import { describe, expect, it } from 'vitest'
import { buildStampPayload } from './write-build-stamp.mjs'
import { environmentDefaultsBanner } from './bundle-env.mjs'
import vm from 'node:vm'
import { validatePreparedBuilderArgs } from './run-electron-builder.mjs'
const require = createRequire(import.meta.url)

const config = {
  schemaVersion: 1, type: 'github-releases', repository: 'Example/preview', channel: 'nightly',
  requireSignatures: false,
  identity: { appId: 'com.example.preview', displayName: 'Example Preview', appNamePascal: 'ExamplePreview',
    artifactNamePascal: 'ExamplePreview', windowsExecutableName: 'example-preview', cliName: 'example-preview' },
  isolation: { dataDirSuffix: '-example-preview' }
}

// Required lazily so the first RED identifies missing behavior rather than a loader failure.
describe('admitted GitHub distribution packaging', () => {
  it('admits only explicitly prepared NSIS targets instead of silently defaulting to MSIX', () => {
    expect(() => validatePreparedBuilderArgs(['--win', 'nsis', '--publish', 'never'],
      { formats: ['nsis', 'zip'], target: 'win32-x64' })).not.toThrow()
    expect(() => validatePreparedBuilderArgs(['--win', 'nsis'],
      { formats: ['msix'], target: 'win32-x64' })).toThrow()
  })
  it('overrides every feed and protocol identity without mutating the official config', () => {
    const { distributionBuilderConfig } = require('../distribution.cjs')
    const official = require('../electron-builder.config.cjs')
    const result = distributionBuilderConfig(official, config, 'nsis')
    expect(official.win.target).toEqual(['msix'])
    expect(result.appId).toBe(config.identity.appId)
    expect(result.productName).toBe(config.identity.displayName)
    expect(result.protocols[0].schemes).toEqual(['example-preview'])
    for (const publishers of [result.publish, result.mac.publish]) {
      expect(publishers).toEqual([{ provider: 'github', owner: 'Example', repo: 'preview', channel: 'nightly' }])
    }
    expect(result.win.target).toEqual(['nsis'])
    expect(result.win.extraResources).toEqual([])
    expect(result.win.sign).toBe(false)
    expect(result.win.verifyUpdateCodeSignature).toBe(false)
    expect(result.mac.sign).toBeNull()
    expect(result.forceCodeSigning).toBe(false)
  })
  it('passes the installed builder schema and requests all required differential artifacts', async () => {
    const { distributionBuilderConfig } = require('../distribution.cjs')
    const { validateConfiguration } = await import('app-builder-lib/internal')
    const official = require('../electron-builder.config.cjs')
    const result = distributionBuilderConfig(official, config, 'dmg')
    expect(result.dmg.writeUpdateInfo).toBe(true)
    expect(result.nsis.differentialPackage).toBe(true)
    await expect(validateConfiguration(result, { isEnabled: false })).resolves.toBeUndefined()
  })
  it('requires a configured Windows signer and selects the EXE-capable NSIS signing hook', () => {
    const { distributionBuilderConfig } = require('../distribution.cjs')
    const official = require('../electron-builder.config.cjs')
    const signed = { ...config, requireSignatures: true }
    expect(() => distributionBuilderConfig({ ...official, win: { ...official.win, sign: undefined } }, signed, 'nsis')).toThrow('publisher and signer')
    const built = distributionBuilderConfig({ ...official, win: { ...official.win,
      sign: { type: 'signtool', publisherName: 'Fixture Publisher', sign: './official-hook.mjs' } } }, signed, 'nsis')
    expect(built.win.sign.sign).toBe('./scripts/sign-distribution.mjs')
    expect(built.win.verifyUpdateCodeSignature).toBe(true)
    expect(built.forceCodeSigning).toBe(true)
  })
  it('bakes distinct portable/manual and installed/signed update owners', () => {
    const payload = { runtime: { commands: { hermes: 'bin/example-preview' } } }
    const env = { HERMES_DESKTOP_VARIANT: 'bundled', HERMES_PAYLOAD_VERSION: '1.2.3-nightly.17' }
    const stamp = { commit: 'a'.repeat(40), dirty: false, source: 'ci' }
    const metadata = { config: { ...config, requireSignatures: true }, configSha256: 'b'.repeat(64), format: 'nsis' }
    const installer = buildStampPayload(stamp, env, 'win32', payload, metadata)
    const portable = buildStampPayload(stamp, env, 'win32', payload, { ...metadata, format: 'zip' })
    expect(installer.releaseDistribution).toEqual({ ...metadata, signingStatus: 'required' })
    expect(installer.updateMechanism).toBe('electron-updater')
    expect(portable.updateMechanism).toBe('external')
    const unsigned = buildStampPayload(stamp, env, 'darwin', payload, { ...metadata, config, format: 'dmg' })
    expect(unsigned.updateMechanism).toBe('external')
    expect(unsigned.releaseDistribution.signingStatus).toBe('unsigned-manual-preview')
  })

  it('forces isolated baked defaults before imports despite inherited normal profile overrides', () => {
    const values = { HERMES_HOME: null, HERMES_SHARED_AUTH_DIR: null, HERMES_DESKTOP_USER_DATA_DIR: null,
      HERMES_DATA_DIR_SUFFIX: '-example-preview' }
    const env = { HERMES_HOME: '/normal', HERMES_SHARED_AUTH_DIR: '/normal/auth',
      HERMES_DESKTOP_USER_DATA_DIR: '/normal/userData', HERMES_DATA_DIR_SUFFIX: '-other' }
    vm.runInNewContext(environmentDefaultsBanner(JSON.stringify(values), true), { process: { env } })
    expect(env).toEqual({ HERMES_HOME: '', HERMES_SHARED_AUTH_DIR: '', HERMES_DESKTOP_USER_DATA_DIR: '',
      HERMES_DATA_DIR_SUFFIX: '-example-preview' })
  })
  it.each(['AppImage', 'deb'])('packages Linux %s as an externally updated payload with no Linux feed', async format => {
    const { distributionBuilderConfig } = require('../distribution.cjs')
    const built = distributionBuilderConfig(require('../electron-builder.config.cjs'), config, format, 'linux')
    expect(built.publish).toBeNull()
    expect(built.linux.publish).toBeNull()
    expect(built.linux.target).toEqual([format])
    expect(built.appId).toBe(config.identity.appId)
    expect(built.extraMetadata.desktopName).toBe(config.identity.appId)
    expect(built.protocols[0].schemes).toEqual([config.identity.cliName])
    expect(() => validatePreparedBuilderArgs(['--linux', format],
      { formats: [format], target: 'linux-x64' })).not.toThrow()
    const { validateConfiguration } = await import('app-builder-lib/internal')
    await expect(validateConfiguration(built, { isEnabled: false })).resolves.toBeUndefined()
    const stamp = buildStampPayload({ commit: 'a'.repeat(40), source: 'ci', dirty: false },
      { HERMES_DESKTOP_VARIANT: 'bundled', HERMES_PAYLOAD_VERSION: '1.2.3-nightly.1' }, 'linux',
      { runtime: { commands: { hermes: 'bin/example-preview' } } },
      { config, configSha256: 'b'.repeat(64), format })
    expect(stamp.updateMechanism).toBe('external')
    expect(stamp.releaseDistribution).toEqual({ config, configSha256: 'b'.repeat(64), format,
      signingStatus: 'unsigned-manual-preview' })
  })
  it('publishes Mac ZIP metadata but never a portable Windows ZIP updater feed', () => {
    const { distributionBuilderConfig } = require('../distribution.cjs')
    const official = require('../electron-builder.config.cjs')
    const mac = distributionBuilderConfig(official, config, 'zip', 'darwin')
    const portable = distributionBuilderConfig(official, config, 'zip', 'win32')
    expect(mac.mac.publish[0]).toMatchObject({ provider: 'github', owner: 'Example', repo: 'preview', channel: 'nightly' })
    expect(mac.artifactName).not.toContain('-portable')
    expect(portable.publish).toBeNull()
    expect(portable.artifactName).toContain('-portable')
  })
})
