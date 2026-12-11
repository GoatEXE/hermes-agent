// Synthetic driver contracts only: none of these tests is installed native smoke proof.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { once } from 'node:events'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import vm from 'node:vm'

import { afterEach, beforeAll, describe, expect, it } from 'vitest'
import { WebSocketServer } from 'ws'
import yaml from 'js-yaml'

import * as smokeDriver from '../../../scripts/fork_release/smoke-driver.mjs'

import {
  featureProbeSource,
  prepareFreshProfile,
  validateFeatureMetadata,
  validateLiveIdentity
} from '../../../scripts/fork_release/smoke-driver.mjs'

const driver = fileURLToPath(new URL('../../../scripts/fork_release/smoke-driver.mjs', import.meta.url))
const directories = []
const empty = { identity: null, items: [], organizations: [], collections: [], selection: null }
let probe

function tempDirectory() {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'fork-smoke-driver-'))
  directories.push(directory)
  return directory
}

beforeAll(async () => { probe = await featureProbeSource() })
afterEach(() => {
  for (const directory of directories.splice(0)) fs.rmSync(directory, { recursive: true, force: true })
})

describe('fork native smoke driver transport', () => {
  it('uses the official renderer ticket transport without returning credentials', async () => {
    let minted = 0, closed = 0, called = 0
    class SyntheticSocket {
      constructor(url, protocols) {
        queueMicrotask(() => {
          const target = new URL(url)
          const admitted = target.pathname === '/api/ws' && target.searchParams.get('native_dial') === 'synthetic-reservation'
            && target.searchParams.get('profile') === 'default' && !target.searchParams.has('ticket')
            && JSON.stringify(protocols) === JSON.stringify(['hermes-gateway-v1', 'hermes-gateway-ticket.synthetic-ticket'])
          if (!admitted) { this.onerror?.({}); return }
          this.protocol = 'hermes-gateway-v1'
          this.onopen?.({})
          this.onmessage?.({ data: JSON.stringify({ jsonrpc: '2.0', method: 'event', params: { type: 'gateway.ready', payload: { session_authority: true } } }) })
        })
      }
      send(text) {
        const frame = JSON.parse(text)
        assert.ok(['vault.bitwarden.items', 'vault.sources'].includes(frame.method))
        called++
        assert.deepEqual(frame.params, {})
        const result = frame.method === 'vault.sources'
          ? { sources: [{ name: 'bitwarden', installed: true, enabled: true, unlocked: false }] } : empty
        queueMicrotask(() => this.onmessage?.({ data: JSON.stringify({ jsonrpc: '2.0', id: frame.id, result }) }))
      }
      close() { closed++ }
    }
    const context = vm.createContext({ URL, TextDecoder, TextEncoder, WebSocket: SyntheticSocket, setTimeout, clearTimeout,
      window: { hermesDesktop: { getGatewayWsUrl: async () => {
        minted++
        return { ok: true, wsUrl: 'ws://127.0.0.1:9/api/ws?native_dial=synthetic-reservation&profile=default&ticket=synthetic-ticket' }
      } } } })
    const result = await vm.runInContext(probe, context)
    assert.equal(JSON.stringify(result), JSON.stringify({ ...empty, bitwardenInstalled: true }))
    assert.deepEqual([minted, called, closed], [1, 2, 1])
  })

  it.each([true, false])('checks CLI availability (%s) over a real synthetic loopback WebSocket', async installed => {
    const server = new WebSocketServer({ host: '127.0.0.1', port: 0, verifyClient: info => {
      const url = new URL(info.req.url, 'http://127.0.0.1')
      return !url.searchParams.has('ticket') && url.searchParams.get('native_dial') === 'synthetic'
        && info.req.headers['sec-websocket-protocol'] === 'hermes-gateway-v1, hermes-gateway-ticket.synthetic'
    } })
    let peerClosed, requests = 0
    server.on('connection', peer => {
      peerClosed = once(peer, 'close')
      peer.on('message', text => {
        const frame = JSON.parse(String(text))
        assert.ok(['vault.bitwarden.items', 'vault.sources'].includes(frame.method))
        requests++
        const result = frame.method === 'vault.sources' ? { sources: [{ name: 'bitwarden', installed }] } : empty
        peer.send(JSON.stringify({ jsonrpc: '2.0', id: frame.id, result }))
      })
    })
    await once(server, 'listening')
    try {
      const context = vm.createContext({ URL, TextDecoder, TextEncoder, WebSocket, setTimeout, clearTimeout,
        window: { hermesDesktop: { getGatewayWsUrl: async () => ({ ok: true,
          wsUrl: `ws://127.0.0.1:${server.address().port}/api/ws?native_dial=synthetic&ticket=synthetic` }) } } })
      const result = await vm.runInContext(probe, context)
      assert.equal(JSON.stringify(result), JSON.stringify({ ...empty, bitwardenInstalled: installed }))
      if (installed) expect(() => validateFeatureMetadata(result)).not.toThrow()
      else expect(() => validateFeatureMetadata(result)).toThrow('Bitwarden CLI')
      assert.equal(requests, 2)
      await peerClosed
    } finally {
      for (const peer of server.clients) peer.terminate()
      await new Promise(resolve => server.close(resolve))
    }
  })

  it.each([
    ['mint', 'mint'], ['admission', 'admission'], ['connect', 'connect'],
    ['protocol', 'connect'], ['rpc', 'rpc'], ['malformed', 'rpc'],
    ['send', 'rpc'], ['close', 'rpc'], ['timeout', 'timeout']
  ])('bounds and sanitizes %s failure while cleaning up its socket', async (failure, stage) => {
    let closed = 0, timerCleared = false
    class SyntheticSocket {
      constructor() {
        if (failure === 'connect') throw new Error('synthetic-sensitive-detail')
        this.protocol = failure === 'protocol' ? '' : 'hermes-gateway-v1'
        queueMicrotask(() => this.onopen?.({}))
      }
      send(text) {
        if (failure === 'timeout') return
        if (failure === 'send') throw new Error('synthetic-sensitive-detail')
        if (failure === 'malformed') { queueMicrotask(() => this.onmessage?.({ data: 'not-json' })); return }
        if (failure === 'close') { queueMicrotask(() => this.onclose?.({ reason: 'synthetic-sensitive-detail' })); return }
        const frame = JSON.parse(text)
        queueMicrotask(() => this.onmessage?.({ data: JSON.stringify({ jsonrpc: '2.0', id: frame.id,
          error: { code: -32603, message: 'synthetic-sensitive-detail' } }) }))
      }
      close() { closed++ }
    }
    const context = vm.createContext({ URL, TextDecoder, TextEncoder, WebSocket: SyntheticSocket,
      setTimeout: fn => { if (failure === 'timeout') queueMicrotask(fn); return 1 },
      clearTimeout: () => { timerCleared = true },
      window: { hermesDesktop: { getGatewayWsUrl: async () => {
        if (failure === 'mint') throw new Error('synthetic-sensitive-detail')
        if (failure === 'admission') return { ok: false, error: 'synthetic-sensitive-detail' }
        return { ok: true, wsUrl: 'ws://127.0.0.1:9/api/ws?native_dial=synthetic&ticket=synthetic-ticket' }
      } } } })
    await assert.rejects(vm.runInContext(probe, context), error => {
      assert.equal(error.message, `Feature RPC failed (${stage})`)
      return true
    })
    assert.equal(closed, ['mint', 'admission', 'connect'].includes(failure) ? 0 : 1)
    assert.equal(timerCleared, true)
  })
})

describe('fork Windows observer diagnostic (synthetic contracts, not native proof)', () => {
  it('requires real process, creation-time and listener observations with bounded hidden children', () => {
    const outputs = [JSON.stringify([{ ProcessId: 42, ParentProcessId: 1, ExecutablePath: 'synthetic', CommandLine: 'private-argv' }]), '1700000000000', '[42]']
    const commands = []
    const execute = (command, args, options) => {
      expect(command).toBe('powershell.exe')
      expect(args.slice(0, 3)).toEqual(['-NoProfile', '-NonInteractive', '-Command'])
      expect(options).toEqual({ encoding: 'utf8', timeout: 30_000, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] })
      commands.push(command)
      return { status: 0, stdout: outputs.shift(), stderr: 'private-stderr' }
    }
    expect(smokeDriver.probeWindowsObserver(43123, 42, execute)).toBeUndefined()
    expect(commands).toHaveLength(3)
  })

  it.each([
    ['process-table', 0, 'query'], ['process-table', 0, 'projection'],
    ['process-table', 0, 'serialization'], ['creation-time', 1, 'query'], ['listener', 2, 'query'],
    ['process-table', 0, 'startup'],
  ])('reports only fixed %s/%s phase markers on timeout', (kind, index, phase) => {
    const outputs = ['[{"ProcessId":42,"ParentProcessId":1,"ExecutablePath":"synthetic","CommandLine":"private-argv"}]', '1700000000000']
    let calls = 0
    const execute = () => calls++ < index
      ? { status: 0, stdout: outputs.shift() }
      : { status: null, stdout: 'private-native-process-list',
        stderr: `private-native-stderr\n${phase === 'startup' ? '' : `fork-observer:${phase}\r\n`}fork-observer:private-profile\n`,
        error: { code: 'ETIMEDOUT', message: 'private-native-error' } }
    expect(() => smokeDriver.probeWindowsObserver(43123, 42, execute))
      .toThrow(`Native observer probe failed (${kind}/${phase}; timeout)`)
    expect(calls).toBe(index + 1)
  })

  it.each(['wrong-listener', 'empty-table', 'invalid-json', 'spawn', 'exit'])(
    'fails closed on %s without propagating native data', failure => {
      const outputs = [failure === 'empty-table' ? '[]' : failure === 'invalid-json' ? 'private-invalid-json'
        : '[{"ProcessId":42,"ParentProcessId":1,"ExecutablePath":"synthetic","CommandLine":"private-argv"}]',
      '1700000000000', '[999]']
      const execute = () => ({ stdout: outputs.shift(), stderr: 'private-stderr',
        status: failure === 'exit' ? 1 : 0, error: failure === 'spawn' ? { code: 'ENOENT', message: 'private-path' } : undefined })
      const kind = failure === 'wrong-listener' ? 'listener' : 'process-table'
      const reason = ['spawn', 'exit'].includes(failure) ? failure : 'invalid-output'
      expect(() => smokeDriver.probeWindowsObserver(43123, 42, execute))
        .toThrow(`Native observer probe failed (${kind}/startup; ${reason})`)
    })

  it('rejects shell-shaped targets before creating a child', () => {
    let called = false
    for (const [port, pid] of [['123;private', 42], [43123, '42;private'], [0, 42], [43123, -1]]) {
      expect(() => smokeDriver.probeWindowsObserver(port, pid, () => { called = true })).toThrow('Invalid native observer probe target')
    }
    expect(called).toBe(false)
  })

  it('keeps diagnostic CLI admission on hosted runners only', () => {
    const env = { ...process.env }
    delete env.GITHUB_ACTIONS
    const result = spawnSync(process.execPath, [driver, '--observer-probe'], { env, encoding: 'utf8', timeout: 30_000 })
    expect(result.status).not.toBe(0)
    expect(result.stderr).toContain('GitHub-hosted')
    expect(result.stdout).not.toContain('passed')
  })
})

describe('actual shared Windows observer diagnostic (synthetic contracts, not native proof)', () => {
  const runtime = () => ({ platform: 'win32', arch: 'x64', pid: process.pid, ppid: process.ppid,
    env: { GITHUB_ACTIONS: 'true', RUNNER_ENVIRONMENT: 'github-hosted', pSmOdUlEpAtH: 'private-module-path' } })

  it.each(['hardlink', 'distinct'])('uses physical file identity for the diagnostic own-image oracle: %s', async aliasKind => {
    // Real filesystem identity, synthetic observer data: not native Windows OS proof.
    const directory = tempDirectory()
    const image = path.join(directory, 'runtime-image')
    const alias = path.join(directory, 'observer-image')
    fs.writeFileSync(image, 'same bytes are not sufficient')
    if (aliasKind === 'hardlink') fs.linkSync(image, alias)
    else fs.copyFileSync(image, alias)
    expect(fs.realpathSync(image)).not.toBe(fs.realpathSync(alias))
    const logs = []
    const probe = smokeDriver.runActualWindowsObserverProbe({
      descriptor: { scope: 'bundled' }, runtime: { ...runtime(), execPath: image }, log: text => logs.push(text),
      loadProvider: async () => ({ createNativeWindowsObserver: () => ({ scope: 'bundled' }) }),
      loadObserver: async () => ({
        readNativeProcesses: () => [{ pid: process.pid, parentPid: process.ppid }],
        processStartTime: () => 1700000000,
        localBackendProcess: () => ({ pid: process.pid, parentPid: process.ppid, ownership: 'child', executable: alias }),
      }),
    })
    if (aliasKind === 'hardlink') {
      await expect(probe).resolves.toBeUndefined()
      expect(logs.at(-1)).toBe('fork actual observer: complete (diagnostic only)')
    } else {
      await expect(probe).rejects.toThrow('Actual observer probe failed (executable; error)')
      expect(logs).not.toContain('fork actual observer: complete (diagnostic only)')
    }
    expect(logs).toContain('fork actual observer: executable')
    expect(logs.join('\n')).not.toContain(directory)
  })

  it.each(['none', 'topology', 'detail', 'listeners', 'listener-detail', 'unknown-category'])(
    'traces exact shared provider operations and sanitizes their %s outcome without extra queries', async failure => {
      const operations = []
      const logs = []
      let details = 0
      const read = operation => {
        operations.push(operation)
        if (operation === 'detail') details++
        const fails = operation === failure || (failure === 'listener-detail' && operation === 'detail' && details === 2)
          || (failure === 'unknown-category' && operation === 'listeners')
        if (fails) throw Object.assign(new Error('private argv stderr path JSON'), {
          observerCategory: failure === 'unknown-category' ? 'private-category' : 'unavailable' })
      }
      const provider = { scope: 'bundled',
        topology() { read('topology'); return [{ pid: process.pid, parentPid: process.ppid }] },
        detail(pid) { read('detail'); return { pid, parentPid: process.ppid, executable: process.execPath, createTime: 1700000000 } },
        listeners() { read('listeners'); return [process.pid] },
      }
      const probe = smokeDriver.runActualWindowsObserverProbe({ descriptor: { scope: 'bundled' },
        runtime: { ...runtime(), execPath: process.execPath }, log: text => logs.push(text),
        loadProvider: async () => ({ createNativeWindowsObserver: () => provider }) })
      const expected = ['topology', 'detail', 'topology', 'listeners', 'detail', 'listeners', 'detail']
      if (failure === 'none') await expect(probe).resolves.toBeUndefined()
      else {
        const stage = failure === 'topology' ? 'process-table' : failure === 'detail' ? 'creation-time' : 'listener'
        await expect(probe).rejects.toThrow(`Actual observer probe failed (${stage}; ${failure === 'unknown-category' ? 'error' : 'unavailable'})`)
      }
      expect(operations).toEqual(expected.slice(0, operations.length))
      const trace = logs.filter(line => line.startsWith('fork actual observer operation: '))
      const expectedTrace = operations.flatMap((operation, index) => index === operations.length - 1 && failure !== 'none'
        ? [`fork actual observer operation: ${operation}/start`]
        : [`fork actual observer operation: ${operation}/start`, `fork actual observer operation: ${operation}/complete`])
      expect(trace).toEqual(expectedTrace)
      if (failure === 'none') expect(operations).toEqual(expected)
      expect(logs.join('\n')).not.toMatch(/private|argv|stderr|JSON|1700000000/)
    })

  it('calls the shared observer against its real loopback listener using parent ancestry only', async () => {
    const { createConnection } = await import('node:net')
    let port, read = 0, matched = 0, timed = 0
    const logs = []
    await smokeDriver.runActualWindowsObserverProbe({ runtime: runtime(), log: text => logs.push(text),
      loadObserver: async () => ({
        readNativeProcesses(...args) {
          expect(args).toEqual([])
          read++
          return [{ pid: process.pid, parentPid: process.ppid }]
        },
        processStartTime(pid) {
          expect(pid).toBe(process.pid)
          timed++
          return 1700000000
        },
        async localBackendProcess(...args) {
          expect(args).toHaveLength(2)
          expect(args[1]).toBe(process.ppid)
          port = args[0]
          const socket = createConnection({ host: '127.0.0.1', port })
          await once(socket, 'connect')
          socket.destroy()
          matched++
          return { pid: process.pid, parentPid: process.ppid, ownership: 'child' }
        }
      }) })
    expect([read, timed, matched]).toEqual([1, 1, 1])
    expect(logs).toContain('fork actual observer: creation-time')
    expect(logs.join('\n')).not.toContain('1700000000')
    expect(logs).toContain(JSON.stringify({ environmentPhase: 'node-before-observer',
      casing: 'other', PRESENT: true, NONEMPTY: true }))
    expect(logs.at(-1)).toBe('fork actual observer: complete (diagnostic only)')
    const socket = createConnection({ host: '127.0.0.1', port })
    await expect(once(socket, 'connect')).rejects.toMatchObject({ code: 'ECONNREFUSED' })
    socket.destroy()
    expect(logs.join('\n')).not.toContain('private')
  })
  it.each([
    ['library', 'error'], ['process-table', 'timeout'], ['creation-time', 'timeout'], ['listener', 'spawn'],
    ['own-pid', 'error'], ['parent-pid', 'error'], ['wrong-listener', 'error'], ['wrong-ownership', 'error']
  ])('sanitizes %s failure and closes its real listener', async (failure, kind) => {
    const { createServer } = await import('node:net')
    let server
    const logs = []
    const error = Object.assign(new Error('private-error argv token stderr raw-json'),
      { code: ['process-table', 'creation-time'].includes(failure) ? 'ETIMEDOUT' : failure === 'listener' ? 'ENOENT' : 'private-code' })
    const stage = failure === 'library' ? 'library' : failure === 'creation-time' ? 'creation-time'
      : ['own-pid', 'parent-pid', 'process-table'].includes(failure) ? 'process-table' : 'listener'
    await expect(smokeDriver.runActualWindowsObserverProbe({ runtime: runtime(), log: text => logs.push(text),
      makeServer: () => { server = createServer(); return server },
      loadObserver: async () => {
        if (failure === 'library') throw error
        return {
          readNativeProcesses() {
            if (failure === 'process-table') throw error
            return [{ pid: failure === 'own-pid' ? -1 : process.pid,
              parentPid: failure === 'parent-pid' ? -1 : process.ppid }]
          },
          processStartTime: () => { if (failure === 'creation-time') throw error; return 1700000000 },
          localBackendProcess() {
            if (failure === 'listener') throw error
            return { pid: failure === 'wrong-listener' ? -1 : process.pid, parentPid: process.ppid,
              ownership: failure === 'wrong-ownership' ? 'host-ledger' : 'child' }
          }
        }
      } })).rejects.toThrow(`Actual observer probe failed (${stage}; ${kind})`)
    if (server) expect(server.listening).toBe(false)
    expect(logs.join('\n')).not.toMatch(/private|complete/)
  })

  it.each([null, undefined, NaN, Infinity, 0, -1])('fails closed on unreadable creation time without outputting it: %s', async value => {
    const logs = []
    let observed = false
    await expect(smokeDriver.runActualWindowsObserverProbe({ runtime: runtime(), log: text => logs.push(text),
      loadObserver: async () => ({
        readNativeProcesses: () => [{ pid: process.pid, parentPid: process.ppid }],
        processStartTime: pid => { expect(pid).toBe(process.pid); return value },
        localBackendProcess: () => { observed = true; return { pid: process.pid, parentPid: process.ppid, ownership: 'child' } },
      }) })).rejects.toMatchObject({ message: 'Actual observer probe failed (creation-time; error)' })
    expect(observed).toBe(false)
    expect(logs.join('\n')).not.toMatch(/complete|private|1700000000/)
  })

  it('sanitizes a failed close rather than claiming completion', async () => {
    const { createServer } = await import('node:net')
    const logs = []
    let server
    await expect(smokeDriver.runActualWindowsObserverProbe({ runtime: runtime(), log: text => logs.push(text),
      makeServer: () => {
        server = createServer()
        const close = server.close.bind(server)
        server.close = callback => close(() => callback(new Error('private-close-path')))
        return server
      },
      loadObserver: async () => ({
        readNativeProcesses: () => [{ pid: process.pid, parentPid: process.ppid }],
        processStartTime: () => 1700000000,
        localBackendProcess: () => ({ pid: process.pid, parentPid: process.ppid, ownership: 'child' })
      }) })).rejects.toThrow('Actual observer probe failed (cleanup; error)')
    expect(server.listening).toBe(false)
    expect(logs.join('\n')).not.toMatch(/complete|private/)
  })

  it('sanitizes listener startup failure without running OS queries', async () => {
    const { createServer } = await import('node:net')
    const logs = []
    let queried = false
    await expect(smokeDriver.runActualWindowsObserverProbe({ runtime: { ...runtime(), env: {
      GITHUB_ACTIONS: 'true', RUNNER_ENVIRONMENT: 'github-hosted' } }, log: text => logs.push(text),
      makeServer: () => {
        const server = createServer()
        server.listen = () => { queueMicrotask(() => server.emit('error', new Error('private-listen'))); return server }
        return server
      }, loadObserver: async () => ({ readNativeProcesses: () => { queried = true } }) }))
      .rejects.toThrow('Actual observer probe failed (listen; error)')
    expect(queried).toBe(false)
    expect(logs).toContain(JSON.stringify({ environmentPhase: 'node-before-observer',
      casing: 'absent', PRESENT: false, NONEMPTY: false }))
    expect(logs.join('\n')).not.toMatch(/complete|private/)
  })

  it.each([
    { platform: 'darwin' }, { arch: 'arm64' },
    { env: { GITHUB_ACTIONS: 'true', RUNNER_ENVIRONMENT: 'self-hosted' } },
    { env: { GITHUB_ACTIONS: 'false', RUNNER_ENVIRONMENT: 'github-hosted' } }
  ])('rejects unadmitted hosts before importing or listening: %j', async overrides => {
    let touched = false
    await expect(smokeDriver.runActualWindowsObserverProbe({ runtime: { ...runtime(), ...overrides },
      log: () => { touched = true }, loadObserver: () => { touched = true }, makeServer: () => { touched = true } }))
      .rejects.toThrow('Actual observer probe failed (admission; error)')
    expect(touched).toBe(false)
  })

  it('uses the real shared library loader on this host without claiming native Windows proof', async () => {
    const logs = []
    await smokeDriver.runActualWindowsObserverProbe({ runtime: { ...runtime(), pid: process.pid, ppid: process.ppid },
      log: text => logs.push(text) })
    expect(logs.at(-1)).toBe('fork actual observer: complete (diagnostic only)')
  })

  it('admits the host before reading an observer descriptor', () => {
    const result = spawnSync(process.execPath, [driver, '--actual-observer-probe', path.join(tempDirectory(), 'private-absent.json')], {
      env: { ...process.env, GITHUB_ACTIONS: 'false', RUNNER_ENVIRONMENT: 'github-hosted' },
      encoding: 'utf8', timeout: 30_000 })
    expect(result.status).toBe(1)
    expect(result.stderr.trim()).toBe('fork native driver: Actual observer probe failed (admission; error)')
  })

  it('routes the actual diagnostic CLI flag without reading an app spec', () => {
    const result = spawnSync(process.execPath, [driver, '--actual-observer-probe'], {
      env: { ...process.env, GITHUB_ACTIONS: 'false', RUNNER_ENVIRONMENT: 'github-hosted' },
      encoding: 'utf8', timeout: 30_000 })
    expect(result.status).toBe(1)
    expect(result.stderr.trim()).toBe('fork native driver: Actual observer probe failed (admission; error)')
  })
})

describe('module path diagnostics (synthetic contracts)', () => {
  it('threads an explicit bundled provider through the actual shared diagnostic without a home', async () => {
    const descriptor = { scope: 'bundled', python: 'private-python', sitePackages: 'private-site' }
    const provider = { scope: 'bundled' }
    let checked = 0
    const logs = []
    await smokeDriver.runActualWindowsObserverProbe({ descriptor,
      runtime: { platform: 'win32', arch: 'x64', pid: process.pid, ppid: process.ppid, execPath: process.execPath,
        env: { GITHUB_ACTIONS: 'true', RUNNER_ENVIRONMENT: 'github-hosted' } }, log: text => logs.push(text),
      loadProvider: async () => ({ createNativeWindowsObserver(input) { expect(input).toBe(descriptor); return provider } }),
      loadObserver: async () => ({
        readNativeProcesses(input) { expect(input).toMatchObject({ scope: 'bundled' }); checked++; return [{ pid: process.pid, parentPid: process.ppid }] },
        processStartTime(pid, input) { expect(input).toMatchObject({ scope: 'bundled' }); checked++; return 1700000000 },
        localBackendProcess(port, ppid, home, input) {
          expect(input).toMatchObject({ scope: 'bundled' }); expect(home).toBeUndefined(); checked++
          return { pid: process.pid, parentPid: process.ppid, executable: process.execPath, ownership: 'child' }
        }
      }) })
    expect(checked).toBe(3)
    expect(logs.at(-1)).toContain('complete')
    expect(logs.join('\n')).not.toContain('private')
  })

  it.each([
    [{}, 'absent', false, false], [{ PSModulePath: 'private-value' }, 'canonical', true, true],
    [{ PSMODULEPATH: 'private-value' }, 'uppercase', true, true], [{ psmodulepath: '' }, 'lowercase', true, false],
    [{ pSmOdUlEpAtH: 'private-value' }, 'other', true, true],
    [{ PSModulePath: '', PSMODULEPATH: 'private-value' }, 'multiple', true, true],
  ])('reports only fixed categories and casefolded booleans: %s', (env, casing, PRESENT, NONEMPTY) => {
    expect(smokeDriver.modulePathDiagnostic({ ...env, 'private-key': 'private-secret' }))
      .toEqual({ casing, PRESENT, NONEMPTY })
  })
})

describe('installed driver observer boundary (synthetic contracts, not native proof)', () => {
  it.each([
    ['unchanged', 'uppercase', true, true], ['case', 'canonical', false, true],
    ['value', 'uppercase', true, false], ['missing', 'absent', false, false],
    ['origin', 'uppercase', true, true], ['unknown-error', 'uppercase', true, true],
  ])('measures %s environment at both boundaries and fails closed without native error data', async (change, casing, SAME_KEYS, SAME_VALUES) => {
    const work = tempDirectory()
    const spec = { platform: 'win32', arch: 'x64', commit: 'a'.repeat(40), work,
      observer: { scope: 'bundled', python: 'private-python', sitePackages: 'private-site' },
      appName: 'Synthetic', version: '1.2.3-nightly.1', updateMechanism: 'external',
      proof: path.join(work, 'no-proof.json') }
    for (const key of ['exe', 'resources', 'osHome', 'payloadRoot']) {
      spec[key] = path.join(work, key)
      fs.mkdirSync(spec[key])
    }
    spec.hermesHome = path.join(work, 'fresh-hermes')
    spec.userData = path.join(work, 'fresh-user-data')
    const identity = { ...spec, pid: process.pid, executable: spec.exe, home: spec.osHome,
      hermesRoot: path.join(spec.hermesHome, 'hermes-agent'), payload: 'bundled' }
    const env = { PSMODULEPATH: 'private-module-value', 'private-key': 'private-secret' }
    const logs = []
    let closed = 0, observed = 0, origin = 0
    const nativeError = Object.assign(new Error('private argv stderr process-table auth path'),
      { code: change === 'unknown-error' ? 'private-code' : 'ETIMEDOUT' })
    const provider = { scope: 'bundled' }
    const dependencies = {
      createNativeWindowsObserver(descriptor) { expect(descriptor).toBe(spec.observer); return provider },
      _electron: { async launch(options) {
        expect(logs.map(JSON.parse)).toEqual([{ environmentPhase: 'node-before-launch',
          casing: 'uppercase', PRESENT: true, NONEMPTY: true }])
        expect(options).toEqual({ executablePath: spec.exe, cwd: work, env,
          args: [`--user-data-dir=${spec.userData}`], timeout: 120_000 })
        if (change === 'case') { delete env.PSMODULEPATH; env.PSModulePath = 'private-module-value' }
        if (change === 'value') env.PSMODULEPATH = 'private-changed'
        if (change === 'missing') delete env.PSMODULEPATH
        return { evaluate: async () => identity, close: async () => { closed++ } }
      } },
      pickAppWindow: async () => {
        const results = [identity, { mode: 'local', baseUrl: 'http://127.0.0.1:43123' }]
        return { evaluate: async () => results.shift() }
      },
      localBackendProcess(...args) {
        observed++
        expect(args).toEqual([43123, process.pid, spec.hermesHome, provider])
        expect(JSON.parse(logs.at(-1))).toEqual({ environmentPhase: 'node-before-observer',
          casing, PRESENT: change !== 'missing', NONEMPTY: change !== 'missing', SAME_KEYS, SAME_VALUES })
        if (change !== 'origin') throw nativeError
        return { private: 'private-process-data' }
      },
      assertBackendOrigin(backend, ...args) {
        origin++
        expect(backend).toEqual({ private: 'private-process-data' })
        expect(args).toEqual([spec.payloadRoot, 'bundled', { appReportedRoot: identity.hermesRoot, installedCommit: spec.commit }])
        throw nativeError
      },
    }
    const phase = change === 'origin' ? 'origin-check' : 'listener'
    const category = change === 'unknown-error' ? 'error' : 'timeout'
    await expect(smokeDriver.runDriver(spec, dependencies, { env, log: text => logs.push(text) }))
      .rejects.toMatchObject({ message: `Native backend observer failed (${phase}; ${category})` })
    expect([closed, observed, origin]).toEqual([1, 1, change === 'origin' ? 1 : 0])
    expect(fs.existsSync(spec.proof)).toBe(false)
    expect(logs.join('\n')).not.toMatch(/private|argv|auth|path/i)
  })
})

describe('observer workflow selection contracts', () => {
  it.each(['powershell', 'psutil', 'private-invalid'])('executes bounded selector for %s', target => {
    const workflow = yaml.load(fs.readFileSync(new URL('../../../.github/workflows/fork-acceptance-probe.yml', import.meta.url), 'utf8'))
    const step = workflow.jobs.source.steps.find(item => item.id === 'observers')
    expect(step).toBeDefined()
    const output = path.join(tempDirectory(), 'output')
    const result = spawnSync('bash', ['-c', step.run], { encoding: 'utf8', timeout: 30_000,
      env: { ...process.env, OBSERVER_TARGET: target, GITHUB_OUTPUT: output } })
    if (target === 'private-invalid') {
      expect(result.status).not.toBe(0)
      expect(fs.existsSync(output)).toBe(false)
    } else {
      expect(result.status).toBe(0)
      const matrix = JSON.parse(fs.readFileSync(output, 'utf8').trim().slice('matrix='.length))
      expect(matrix.include).toHaveLength(target === 'psutil' ? 3 : 6)
      expect(new Set(matrix.include.map(row => row.environment))).toEqual(new Set(['inherited', 'minimal', 'restored-module-path']))
      expect(new Set(matrix.include.map(row => row.observer))).toEqual(new Set(target === 'psutil' ? ['psutil'] : ['phased', 'production-library']))
    }
  })
})

describe('fork native smoke driver admission', () => {
  it.each([false, undefined])('rejects metadata-only smoke without installed Bitwarden (%s)', bitwardenInstalled => {
    expect(() => validateFeatureMetadata({ ...empty, bitwardenInstalled })).toThrow('Bitwarden CLI')
  })

  it('rejects wrong runtime identity and nonempty metadata', () => {
    expect(() => validateLiveIdentity({ platform: 'darwin', arch: 'arm64', commit: 'b'.repeat(40) }, { commit: 'a'.repeat(40) })).toThrow()
    expect(() => validateFeatureMetadata({ ...empty, identity: 'existing-profile' })).toThrow()
    expect(() => validateFeatureMetadata({ ...empty, items: [{ secret: 'not-a-live-secret' }] })).toThrow()
    expect(() => validateFeatureMetadata({ ...empty, bitwardenInstalled: true })).not.toThrow()
  })

  it.each(['darwin', 'win32'])('validates synthetic %s paths without claiming native proof', platform => {
    const root = tempDirectory()
    const work = path.join(root, 'work')
    fs.mkdirSync(work)
    const profileParent = platform === 'win32' ? path.join(root, 'native-profile') : work
    const expected = Object.fromEntries(['hermesHome', 'osHome', 'userData'].map(key => [key, path.join(profileParent, key)]))
    Object.assign(expected, { exe: path.join(work, 'installed-exe'), resources: path.join(work, 'resources') })
    for (const directory of Object.values(expected)) fs.mkdirSync(directory, { recursive: true })
    Object.assign(expected, { platform, arch: platform === 'win32' ? 'x64' : 'arm64', commit: 'a'.repeat(40),
      work, appName: 'Synthetic Preview', version: '1.2.3-nightly.1', updateMechanism: 'external' })
    const live = { ...expected, executable: expected.exe, hermesRoot: path.join(expected.hermesHome, 'hermes-agent'),
      home: expected.osHome, payload: 'bundled' }
    expect(() => validateLiveIdentity(live, expected)).not.toThrow()
    for (const key of ['commit', 'arch', 'platform', 'hermesHome', 'home', 'resources', 'executable', 'hermesRoot', 'appName', 'version', 'payload', 'updateMechanism']) {
      expect(() => validateLiveIdentity({ ...live, [key]: 'different' }, expected), key).toThrow()
    }
    expect(() => validateLiveIdentity({ ...live, userData: expected.osHome }, expected)).toThrow()
  })

  it('refuses the driver CLI on a developer host', () => {
    const env = { ...process.env }
    delete env.GITHUB_ACTIONS
    const result = spawnSync(process.execPath, [driver, path.join(tempDirectory(), 'absent-spec.json')],
      { env, encoding: 'utf8', timeout: 30_000 })
    expect(result.status).not.toBe(0)
    expect(result.stderr).toContain('GitHub-hosted')
  })

  it('prepares only absent synthetic fork profiles and persists local mode', () => {
    const root = tempDirectory()
    const spec = { hermesHome: path.join(root, 'native/Local/hermes-synthetic'),
      userData: path.join(root, 'native/Roaming/Synthetic-synthetic') }
    prepareFreshProfile(spec)
    expect(() => prepareFreshProfile(spec)).toThrow()
    expect(fs.statSync(spec.hermesHome).isDirectory()).toBe(true)
    expect(JSON.parse(fs.readFileSync(path.join(spec.userData, 'connection.json'), 'utf8'))).toEqual({ mode: 'local' })
  })
})
