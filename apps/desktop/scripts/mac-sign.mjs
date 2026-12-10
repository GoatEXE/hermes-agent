import { execFile } from 'node:child_process'
import path from 'node:path'
import { promisify } from 'node:util'

import { repairFrameworkLinks } from './sign-nested-chromium.mjs'
import { createMacSignCache, identityTeam, looseMachOFiles } from './mac-sign-cache.mjs'
import { rehashPayloadDigests } from './payload-digests.mjs'

/** @type {WeakMap<object, { identity: string | null, keychain: string | null }>} */
const appSigningResults = new WeakMap()

/** @param {object | null | undefined} packager */
export function getAppSigningResult(packager) {
  return packager && typeof packager === 'object' ? (appSigningResults.get(packager) ?? null) : null
}

/**
 * @param {(context: import('app-builder-lib').AfterPackContext) => Promise<unknown>} afterPack
 * @param {import('app-builder-lib').CustomMacSign} signer
 * @returns {(context: import('app-builder-lib').AfterPackContext) => Promise<void>}
 */
export function createAdHocMacAfterPack(afterPack, signer) {
  return async context => {
    await afterPack(context)
    if (context.electronPlatformName !== 'darwin') return
    const packager = /** @type {import('app-builder-lib').MacPackager} */ (context.packager)
    // Bind only this build instance. Builder calls sign() after its fuses pass;
    // its normal discovery can select a certificate even for the '-' qualifier
    // (a substring match), or skip a custom signer when no certificate exists.
    /**
     * @param {string} app
     * @param {string | null} _outDir
     * @param {import('app-builder-lib').Arch} arch
     * @param {string} target
     */
    const sign = async (app, _outDir, arch, target) => {
      if (target !== 'mac') throw new Error('Ad-hoc fork signing only supports mac targets')
      repairFrameworkLinks(path.join(app, 'Contents', 'Resources', 'agent-payload'))
      const identity = { name: '-', hash: undefined }
      const opts = await packager.helper.buildSignOptions(app, identity,
        { preAutoEntitlements: false, strictVerify: true }, null, arch, target)
      await signer(opts, packager)
      await promisify(execFile)('codesign', ['--verify', '--deep', '--strict', '--verbose=2', app])
      return true
    }
    Object.defineProperty(packager, 'sign', { value: sign, configurable: true, writable: true })
  }
}

/**
 * @param {Pick<import('app-builder-lib').ElectronSignOptions, 'entitlements' | 'entitlementsInherit' | 'hardenedRuntime'> & { ignore: (file: string) => boolean }} policy
 * @param {{ env?: NodeJS.ProcessEnv, makeCache?: typeof createMacSignCache, team?: typeof identityTeam, sign?: typeof import('@electron/osx-sign').sign }} [deps]
 * @returns {(opts: import('@electron/osx-sign').SignOptions, packager: { helper: Pick<import('app-builder-lib').MacPackager['helper'], 'getOptionsForFile'> }) => Promise<void>}
 */
export function createMacSigner(policy, { env = process.env, makeCache = createMacSignCache, team = identityTeam, sign: signApp } = {}) {
  return async (opts, packager) => {
    const target = opts.platform === 'mas' ? (opts.type === 'development' ? 'mas-dev' : 'mas') : 'mac'
    const optionsForFile = await packager.helper.getOptionsForFile(opts.app, target, policy)
    const inheritedIgnore = opts.ignore
    /** @param {string} file */
    const ignored = file => (typeof inheritedIgnore === 'function' && inheritedIgnore(file)) || policy.ignore(file)
    // Release builds (HERMES_MAC_SIGNATURE_CACHE) sign loose payload binaries through
    // the signature cache with the arguments osx-sign would use (inherited
    // entitlements, hardened runtime, secure timestamp); osx-sign then skips them
    // and still seals every bundle and the app.
    const identity = opts.identity
    const enabled = target === 'mac' && env.HERMES_MAC_SIGNATURE_CACHE && identity && identity !== '-' &&
      policy.entitlementsInherit && policy.hardenedRuntime
    const cache = enabled && policy.entitlementsInherit ? makeCache({
      root: env.HERMES_MAC_SIGNATURE_CACHE, teamId: await team(identity, opts.keychain), identity,
      keychain: opts.keychain, entitlements: policy.entitlementsInherit
    }) : null
    /** @type {Set<string>} */
    const presigned = new Set()
    if (cache) {
      const files = looseMachOFiles(opts.app, ignored)
      const plan = await cache.prepare(files)
      await cache.sign(plan)
      for (const file of files) presigned.add(file)
      console.log(`mac signature cache: ${files.length} loose binaries, ${plan.restored} restored, ` +
        `${plan.pending.length} signed`)
    }
    const sign = signApp ?? (await import('@electron/osx-sign')).sign
    await sign({
      ...opts,
      ignore: file => presigned.has(file) || ignored(file),
      // Batching defers child signatures until after all option callbacks.
      batchCodesignCalls: false,
      optionsForFile: file => {
        if (file === opts.app) {
          rehashPayloadDigests(path.join(opts.app, 'Contents', 'Resources', 'agent-payload'))
        }
        return optionsForFile(file)
      }
    })
    if (target === 'mac' && packager && typeof packager === 'object') {
      appSigningResults.set(packager, { identity: opts.identity ?? null, keychain: opts.keychain ?? null })
    }
  }
}
