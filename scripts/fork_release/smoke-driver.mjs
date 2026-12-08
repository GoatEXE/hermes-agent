// Fork-native metadata smoke. No provider credentials and no mocked backend.
import fs from 'node:fs'
import path from 'node:path'
import { createRequire } from 'node:module'
import { fileURLToPath, pathToFileURL } from 'node:url'

function samePath(left, right) {
  return typeof left === 'string' && typeof right === 'string' && fs.realpathSync(left) === fs.realpathSync(right)
}

function validateLivePaths(live, expected) {
  const exact = { executable: 'exe', resources: 'resources', hermesHome: 'hermesHome', home: 'osHome', userData: 'userData' }
  if (Object.entries(exact).some(([key, target]) => !samePath(live[key], expected[target]))) {
    throw new Error('Running installed paths differ from admitted native fork profile')
  }
  // Bundled hermesRoot names the mutable update root, not the embedded runtime.
  // The real OS listener independently proves the agent-payload interpreter.
  const canonicalRoot = path.join(fs.realpathSync(expected.hermesHome), 'hermes-agent')
  if (typeof live.hermesRoot !== 'string' || path.resolve(live.hermesRoot) !== canonicalRoot) {
    throw new Error('Running mutable root differs from admitted fork profile')
  }
  if (expected.platform === 'darwin') {
    const relative = path.relative(fs.realpathSync(expected.work), fs.realpathSync(live.userData))
    if (relative === '..' || relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative)) {
      throw new Error('Mac Electron userData escaped the redirected home')
    }
  }
}

export function validateLiveIdentity(live, expected) {
  const build = { commit: expected.commit, platform: expected.platform, arch: expected.arch,
    appName: expected.appName, version: expected.version, payload: 'bundled', updateMechanism: expected.updateMechanism }
  if (Object.entries(build).some(([key, value]) => live[key] !== value)) {
    throw new Error('Running installed build identity differs from admitted package')
  }
  validateLivePaths(live, expected)
}


export function prepareFreshProfile(spec) {
  const roots = [spec.hermesHome, spec.userData]
  for (const root of roots) {
    // lstat refuses dangling symlinks too; nothing preexisting is removed.
    let present = true
    try { fs.lstatSync(root) }
    catch (error) {
      if (error.code !== 'ENOENT') throw error
      present = false
    }
    if (present) throw new Error('A fresh VM per format is required; fork profile already exists')
  }
  for (const root of roots) {
    fs.mkdirSync(path.dirname(root), { recursive: true })
    fs.mkdirSync(root)
  }
  fs.writeFileSync(path.join(spec.userData, 'connection.json'), '{"mode":"local"}', { flag: 'wx' })
}

export function validateFeatureMetadata(result) {
  if (result?.identity !== null || result?.selection !== null ||
      !['items', 'organizations', 'collections'].every(key => Array.isArray(result[key]) && result[key].length === 0)) {
    throw new Error('Fresh metadata RPC did not return an empty, credential-free profile')
  }
}

// Runs entirely inside the installed renderer; credentials never leave it.
export async function readFeatureMetadata(openSocket) {
  let stage = 'mint'
  let socket, timer
  try {
    const minted = await window.hermesDesktop.getGatewayWsUrl()
    stage = 'admission'
    const wsUrl = typeof minted === 'string' ? minted : minted?.ok ? minted.wsUrl : null
    const target = new URL(wsUrl)
    if (!['ws:', 'wss:'].includes(target.protocol) ||
        !['127.0.0.1', 'localhost', '[::1]'].includes(target.hostname) ||
        !target.searchParams.get('native_dial') || !target.searchParams.get('ticket')) {
      throw new Error('Native local socket required')
    }
    stage = 'connect'
    socket = openSocket(wsUrl)
    return await new Promise((resolve, reject) => {
      timer = setTimeout(() => { stage = 'timeout'; reject() }, 30_000)
      socket.onerror = socket.onclose = () => reject()
      socket.onopen = () => {
        if (socket.protocol !== 'hermes-gateway-v1') { reject(); return }
        // Native dials are canonical at open (DialReadiness.begin). The read-only
        // metadata RPC needs no client.capabilities hello or server callbacks.
        stage = 'rpc'
        try {
          socket.send(JSON.stringify({ jsonrpc: '2.0', id: 'fork-smoke-metadata',
            method: 'vault.bitwarden.items', params: {} }))
        } catch { reject() }
      }
      socket.onmessage = event => {
        try {
          const message = JSON.parse(String(event.data))
          if (message.id !== 'fork-smoke-metadata') return
          if (message.error || !Object.hasOwn(message, 'result')) reject()
          else resolve(message.result)
        } catch { reject() }
      }
    })
  } catch {
    // Never propagate preload, URL, socket or server error text: it can carry
    // the private ticket/descriptor. Stages are fixed literals, not peer input.
    throw new Error(`Feature RPC failed (${stage})`)
  } finally {
    clearTimeout(timer)
    if (socket) {
      socket.onopen = socket.onerror = socket.onclose = socket.onmessage = null
      socket.close()
    }
  }
}

// Bundle the official renderer auth seam, not a second implementation of its
// ticket/subprotocol rules. Only credential-free code crosses into page.evaluate.
export async function featureProbeSource() {
  const require = createRequire(new URL('../../tests-js/package.json', import.meta.url))
  const { build } = require('esbuild')
  const renderer = fileURLToPath(new URL('../../apps/desktop/src/api/canonical-protocol.ts', import.meta.url))
  const bundle = await build({
    stdin: { contents: `export { openGatewaySocket } from ${JSON.stringify(renderer)}`, loader: 'ts',
      resolveDir: path.dirname(renderer) },
    bundle: true, write: false, format: 'iife', globalName: 'forkNativeTransport', platform: 'browser',
  })
  return `(async () => {\n${bundle.outputFiles[0].text}\nreturn (${readFeatureMetadata.toString()})(forkNativeTransport.openGatewaySocket)\n})()`
}

async function driverDependencies() {
  const require = createRequire(new URL('../../tests-js/package.json', import.meta.url))
  const { _electron } = require('@playwright/test')
  const { pickAppWindow } = createRequire(import.meta.url)('../../tests/install/e2e-assets/update-ui.cjs')
  const { localBackendProcess, assertBackendOrigin } = await import('../../tests-js/scripts/desktop-smoke-process.ts')
  return { _electron, pickAppWindow, localBackendProcess, assertBackendOrigin }
}

function admitDriver() {
  if (process.env.GITHUB_ACTIONS !== 'true' || process.env.RUNNER_ENVIRONMENT !== 'github-hosted') {
    throw new Error('Native driver requires an ephemeral GitHub-hosted Actions runner')
  }
  if (!((process.platform === 'win32' && process.arch === 'x64') ||
        (process.platform === 'darwin' && process.arch === 'arm64'))) {
    throw new Error('Driver Node must be native Windows x64 or Mac arm64')
  }
}

// Use the same installed Electron / preload bridge / OS-listener provenance as
// tests/install/e2e-assets/desktop-smoke.ts, but no mock provider, chat, or credentials.
async function runDriver(spec, dependencies) {
  const { _electron, pickAppWindow, localBackendProcess, assertBackendOrigin } = dependencies
  let app
  prepareFreshProfile(spec)
  try {
    app = await _electron.launch({ executablePath: spec.exe, cwd: spec.work,
      env: process.env, args: [`--user-data-dir=${spec.userData}`], timeout: 120_000 })
    const page = await pickAppWindow(app, () => {})
    const native = await app.evaluate(({ app: electronApp }) => ({
      pid: process.pid, executable: process.execPath, resources: process.resourcesPath,
      platform: process.platform, arch: process.arch, home: electronApp.getPath('home'),
      userData: electronApp.getPath('userData'), appName: electronApp.getName(), version: electronApp.getVersion(),
    }))
    // Validate the real OS/Electron paths before requesting any feature RPC.
    const identity = await page.evaluate(() => window.hermesDesktop.getVersion())
    validateLiveIdentity({ ...native, ...identity }, spec)
    const connection = await page.evaluate(async () => {
      const descriptor = await window.hermesDesktop.getConnection()
      // Never return the descriptor's token or authenticated ws URL to logs.
      return { baseUrl: descriptor.baseUrl, mode: descriptor.mode }
    })
    const base = new URL(connection.baseUrl)
    if (connection.mode !== 'local' || !['127.0.0.1', 'localhost', '[::1]'].includes(base.hostname)) {
      throw new Error('Installed app did not resolve its own local backend')
    }
    const backend = localBackendProcess(Number(base.port), native.pid, spec.hermesHome)
    assertBackendOrigin(backend, spec.payloadRoot, 'bundled', { appReportedRoot: identity.hermesRoot, installedCommit: spec.commit })
    const metadata = await page.evaluate(await featureProbeSource())
    validateFeatureMetadata(metadata)
    await page.screenshot({ path: path.join(spec.work, 'installed-window.png') })
    // A graceful close is required; no success file while the app is still running.
    await Promise.race([app.close(), new Promise((_, reject) => {
      const timer = setTimeout(() => reject(new Error('Installed app did not close')), 20_000)
      timer.unref()
    })])
    app = undefined
    fs.writeFileSync(spec.proof, JSON.stringify({ nonce: spec.nonce, commit: spec.commit,
      checks: { installed: true, backendReady: true, uiReady: true, installedIdentity: true,
        isolatedProfile: true, freshForkProfile: true, backendOrigin: true, featureMetadataRPC: true, gracefulClose: true } }), { flag: 'wx' })
  } finally {
    if (app) await app.close()
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    admitDriver()
    const dependencies = await driverDependencies()
    if (process.argv[2] !== '--preflight') {
      const spec = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'))
      if (spec.platform !== process.platform || spec.arch !== process.arch) throw new Error('Native driver target differs')
      await runDriver(spec, dependencies)
    }
  } catch (error) {
    console.error(`fork native driver: ${error.message}`)
    process.exitCode = 1
  }
}