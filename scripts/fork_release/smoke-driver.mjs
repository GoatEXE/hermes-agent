// Fork-native metadata smoke. No provider credentials and no mocked backend.
import { spawnSync } from 'node:child_process'
import { once } from 'node:events'
import fs from 'node:fs'
import { createServer } from 'node:net'
import path from 'node:path'
import { createRequire } from 'node:module'
import { fileURLToPath, pathToFileURL } from 'node:url'

export function modulePathDiagnostic(env) {
  const entries = Object.entries(env).filter(([key]) => key.toUpperCase() === 'PSMODULEPATH')
  const casing = !entries.length ? 'absent' : entries.length > 1 ? 'multiple'
    : ({ PSModulePath: 'canonical', PSMODULEPATH: 'uppercase', psmodulepath: 'lowercase' }[entries[0][0]] ?? 'other')
  return { casing, PRESENT: entries.length > 0, NONEMPTY: entries.some(([, value]) => Boolean(value)) }
}

function environmentDiagnostic(environmentPhase, env, previous) {
  const result = { environmentPhase, ...modulePathDiagnostic(env) }
  if (previous) {
    const entries = source => Object.entries(source).filter(([key]) => key.toUpperCase() === 'PSMODULEPATH')
    const same = (left, right) => JSON.stringify(left.sort()) === JSON.stringify(right.sort())
    const before = entries(previous), after = entries(env)
    result.SAME_KEYS = same(before.map(([key]) => key), after.map(([key]) => key))
    result.SAME_VALUES = same(before.map(([, value]) => value), after.map(([, value]) => value))
  }
  return JSON.stringify(result)
}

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
  if (result.bitwardenInstalled !== true) {
    throw new Error('Bundled Bitwarden CLI is unavailable in the fresh profile')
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
      const requests = { 'fork-smoke-metadata': 'vault.bitwarden.items', 'fork-smoke-sources': 'vault.sources' }
      const results = new Map()
      timer = setTimeout(() => { stage = 'timeout'; reject() }, 30_000)
      socket.onerror = socket.onclose = () => reject()
      socket.onopen = () => {
        if (socket.protocol !== 'hermes-gateway-v1') { reject(); return }
        // Native dials are canonical at open (DialReadiness.begin). The read-only
        // metadata RPC needs no client.capabilities hello or server callbacks.
        stage = 'rpc'
        try {
          for (const [id, method] of Object.entries(requests)) {
            socket.send(JSON.stringify({ jsonrpc: '2.0', id, method, params: {} }))
          }
        } catch { reject() }
      }
      socket.onmessage = event => {
        try {
          const message = JSON.parse(String(event.data))
          if (!Object.hasOwn(requests, message.id)) return
          if (message.error || !Object.hasOwn(message, 'result')) { reject(); return }
          results.set(message.id, message.result)
          if (results.size === Object.keys(requests).length) {
            const sources = results.get('fork-smoke-sources')?.sources
            const bitwardenInstalled = Array.isArray(sources) && sources.some(source =>
              source?.name === 'bitwarden' && source.installed === true)
            resolve({ ...results.get('fork-smoke-metadata'), bitwardenInstalled })
          }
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

// Diagnostic only: these are the same OS queries as desktop-smoke-process.ts,
// split at fixed boundaries to distinguish cold startup/autoload/query/JSON stalls.
// No result from this probe is accepted as application/backend provenance.
export function probeWindowsObserver(port, pid, execute = spawnSync) {
  if (!Number.isInteger(port) || port < 1 || port > 65535 || !Number.isSafeInteger(pid) || pid < 1) {
    throw new Error('Invalid native observer probe target')
  }
  const queries = [
    { kind: 'process-table', query: '$rows = @(Get-CimInstance Win32_Process)',
      projection: '$rows = @($rows | Select-Object ProcessId,ParentProcessId,ExecutablePath,CommandLine)',
      serialize: 'ConvertTo-Json -Compress -InputObject $rows',
      valid: rows => Array.isArray(rows) && rows.some(row => row.ProcessId === pid && Number.isInteger(row.ParentProcessId)
        && typeof row.ExecutablePath === 'string' && typeof row.CommandLine === 'string') },
    { kind: 'creation-time', query: `$row = Get-CimInstance Win32_Process -Filter 'ProcessId=${pid}' -ErrorAction Stop`,
      projection: '$ms = ([DateTimeOffset]$row.CreationDate).ToUnixTimeMilliseconds()', serialize: '$ms',
      valid: ms => Number.isSafeInteger(ms) && ms > 0 },
    { kind: 'listener', query: `$rows = @(Get-NetTCPConnection -State Listen -LocalPort ${port} -ErrorAction Stop)`,
      projection: '$rows = @($rows.OwningProcess | Sort-Object -Unique)',
      serialize: 'ConvertTo-Json -Compress -InputObject $rows',
      valid: rows => Array.isArray(rows) && rows.length === 1 && rows[0] === pid },
  ]
  const mark = phase => `[Console]::Error.WriteLine('fork-observer:${phase}')`
  for (const query of queries) {
    const script = [mark('started'), "$ErrorActionPreference = 'Stop'",
      '[Console]::OutputEncoding = [Text.UTF8Encoding]::new()',
      mark('query'), query.query, mark('projection'), query.projection,
      mark('serialization'), query.serialize, mark('complete')].join('; ')
    const result = execute('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', script],
      { encoding: 'utf8', timeout: 30_000, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] })
    // Never interpolate arbitrary stderr, argv, JSON, OS paths or error.message.
    const phases = ['started', 'query', 'projection', 'serialization', 'complete']
    let phase = 'startup'
    for (const line of String(result.stderr ?? '').split(/\r?\n/)) {
      const found = phases.find(value => line === `fork-observer:${value}`)
      if (found) phase = found
    }
    let failure = result.error?.code === 'ETIMEDOUT' ? 'timeout'
      : result.error ? 'spawn' : result.status !== 0 ? 'exit' : null
    if (!failure) {
      try { if (!query.valid(JSON.parse(result.stdout))) failure = 'invalid-output' }
      catch { failure = 'invalid-output' }
    }
    if (failure) throw new Error(`Native observer probe failed (${query.kind}/${phase}; ${failure})`)
  }
}

async function runWindowsObserverProbe() {
  if (process.platform !== 'win32') throw new Error('Native observer probe requires Windows')
  const server = createServer()
  try {
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    probeWindowsObserver(server.address().port, process.pid)
    console.log('fork native observer probe: process-table, creation-time, listener passed (diagnostic only)')
  } finally {
    if (server.listening) await new Promise((resolve, reject) => server.close(error => error ? reject(error) : resolve()))
  }
}

function traceActualObserver(observer, log) {
  const trace = (operation, args) => {
    log(`fork actual observer operation: ${operation}/start`)
    const result = observer[operation](...args)
    log(`fork actual observer operation: ${operation}/complete`)
    return result
  }
  return { scope: observer.scope,
    topology: () => trace('topology', []),
    detail: pid => trace('detail', [pid]),
    listeners: port => trace('listeners', [port]),
  }
}

function actualObserverFailureKind(error) {
  const category = error?.observerCategory
  if (['query', 'platform', 'origin', 'bounds', 'unavailable', 'spawn', 'timeout', 'protocol'].includes(category)) return category
  return error?.code === 'ETIMEDOUT' ? 'timeout' : error?.code === 'ENOENT' ? 'spawn' : 'error'
}

// Diagnostic own-image oracle only; installed identity/origin checks remain unchanged.
function sameObservedExecutable(left, right) {
  const first = fs.statSync(left, { bigint: true })
  const second = fs.statSync(right, { bigint: true })
  return first.isFile() && second.isFile() && first.dev !== 0n && first.ino !== 0n
    && second.dev !== 0n && second.ino !== 0n && first.dev === second.dev && first.ino === second.ino
}

// Diagnostic only: import the consumer's exact library calls, preserving their
// own command deadlines. This Node listener is a real child of process.ppid;
// omit hermesHome so neither profile state nor a fabricated ledger is consulted.
export async function runActualWindowsObserverProbe({ runtime = process, log = console.log,
  loadObserver = () => import('../../tests-js/scripts/desktop-smoke-process.ts'),
  makeServer = createServer, descriptor,
  loadProvider = () => import('../../tests-js/scripts/native-windows-observer.ts') } = {}) {
  let stage = 'admission'
  let server
  try {
    if (runtime.platform !== 'win32' || runtime.arch !== 'x64' ||
        runtime.env.GITHUB_ACTIONS !== 'true' || runtime.env.RUNNER_ENVIRONMENT !== 'github-hosted') {
      throw new Error('Unadmitted observer host')
    }
    log(environmentDiagnostic('node-before-observer', runtime.env))
    stage = 'library'
    log('fork actual observer: library')
    const { readNativeProcesses, localBackendProcess, processStartTime } = await loadObserver()
    const observer = descriptor === undefined ? undefined
      : traceActualObserver((await loadProvider()).createNativeWindowsObserver(descriptor), log)
    stage = 'listen'
    log('fork actual observer: listen')
    server = makeServer()
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    stage = 'process-table'
    log('fork actual observer: process-table')
    const own = (observer ? readNativeProcesses(observer) : readNativeProcesses()).find(row => row.pid === runtime.pid)
    if (!own || own.parentPid !== runtime.ppid) throw new Error('Invalid own process')
    stage = 'creation-time'
    log('fork actual observer: creation-time')
    const started = processStartTime(runtime.pid, observer)
    if (!Number.isFinite(started) || started <= 0) throw new Error('Unreadable own creation time')
    stage = 'listener'
    log('fork actual observer: listener')
    const backend = observer
      ? await localBackendProcess(server.address().port, runtime.ppid, undefined, observer)
      : await localBackendProcess(server.address().port, runtime.ppid)
    if (backend.pid !== runtime.pid || backend.parentPid !== runtime.ppid || backend.ownership !== 'child') {
      throw new Error('Invalid own listener')
    }
    if (observer) {
      stage = 'executable'
      log('fork actual observer: executable')
      if (!sameObservedExecutable(backend.executable, runtime.execPath)) throw new Error('Invalid own executable')
    }
  } catch (error) {
    const kind = actualObserverFailureKind(error)
    throw new Error(`Actual observer probe failed (${stage}; ${kind})`)
  } finally {
    if (server?.listening) {
      try {
        await new Promise((resolve, reject) => server.close(error => error ? reject(error) : resolve()))
      } catch {
        throw new Error('Actual observer probe failed (cleanup; error)')
      }
    }
  }
  log('fork actual observer: complete (diagnostic only)')
}

async function driverDependencies() {
  const require = createRequire(new URL('../../tests-js/package.json', import.meta.url))
  const { _electron } = require('@playwright/test')
  const { pickAppWindow } = createRequire(import.meta.url)('../../tests/install/e2e-assets/update-ui.cjs')
  const { localBackendProcess, assertBackendOrigin } = await import('../../tests-js/scripts/desktop-smoke-process.ts')
  const { createNativeWindowsObserver } = await import('../../tests-js/scripts/native-windows-observer.ts')
  return { _electron, pickAppWindow, localBackendProcess, assertBackendOrigin, createNativeWindowsObserver }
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
export async function runDriver(spec, dependencies, { env = process.env, log = console.log } = {}) {
  const { _electron, pickAppWindow, localBackendProcess, assertBackendOrigin } = dependencies
  let app
  let observer
  if (spec.platform === 'win32') {
    try { observer = dependencies.createNativeWindowsObserver(spec.observer) }
    catch { throw new Error('Windows observer configuration failed') }
  }
  prepareFreshProfile(spec)
  const beforeLaunch = { ...env }
  log(environmentDiagnostic('node-before-launch', env))
  try {
    app = await _electron.launch({ executablePath: spec.exe, cwd: spec.work,
      env, args: [`--user-data-dir=${spec.userData}`], timeout: 120_000 })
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
    log(environmentDiagnostic('node-before-observer', env, beforeLaunch))
    let observerPhase = 'listener'
    try {
      const backend = observer
        ? localBackendProcess(Number(base.port), native.pid, spec.hermesHome, observer)
        : localBackendProcess(Number(base.port), native.pid, spec.hermesHome)
      observerPhase = 'origin-check'
      assertBackendOrigin(backend, spec.payloadRoot, 'bundled', { appReportedRoot: identity.hermesRoot, installedCommit: spec.commit })
    } catch (error) {
      // execFileSync errors contain native argv/stderr/process data. Never retain them.
      const kind = error?.code === 'ETIMEDOUT' ? 'timeout' : error?.code === 'ENOENT' ? 'spawn' : 'error'
      throw new Error(`Native backend observer failed (${observerPhase}; ${kind})`)
    }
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
    if (process.argv[2] === '--actual-observer-probe') {
      let descriptor
      if (process.argv[3]) {
        if (process.platform !== 'win32' || process.arch !== 'x64' ||
            process.env.GITHUB_ACTIONS !== 'true' || process.env.RUNNER_ENVIRONMENT !== 'github-hosted') {
          throw new Error('Actual observer probe failed (admission; error)')
        }
        try {
          if (fs.statSync(process.argv[3]).size > 65536) throw new Error('bounds')
          descriptor = JSON.parse(fs.readFileSync(process.argv[3], 'utf8'))
        } catch { throw new Error('Windows observer descriptor invalid') }
      }
      await runActualWindowsObserverProbe({ descriptor })
    } else {
      admitDriver()
      if (process.argv[2] === '--observer-probe') {
        await runWindowsObserverProbe()
      } else {
        const dependencies = await driverDependencies()
        if (process.argv[2] !== '--preflight') {
          const spec = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'))
          if (spec.platform !== process.platform || spec.arch !== process.arch) throw new Error('Native driver target differs')
          await runDriver(spec, dependencies)
        }
      }
    }
  } catch (error) {
    console.error(`fork native driver: ${error.message}`)
    process.exitCode = 1
  }
}