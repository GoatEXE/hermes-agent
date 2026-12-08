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
        if (frame.method !== 'vault.bitwarden.items') return
        called++
        assert.deepEqual(frame.params, {})
        queueMicrotask(() => this.onmessage?.({ data: JSON.stringify({ jsonrpc: '2.0', id: frame.id, result: empty }) }))
      }
      close() { closed++ }
    }
    const context = vm.createContext({ URL, TextDecoder, TextEncoder, WebSocket: SyntheticSocket, setTimeout, clearTimeout,
      window: { hermesDesktop: { getGatewayWsUrl: async () => {
        minted++
        return { ok: true, wsUrl: 'ws://127.0.0.1:9/api/ws?native_dial=synthetic-reservation&profile=default&ticket=synthetic-ticket' }
      } } } })
    const result = await vm.runInContext(probe, context)
    assert.equal(JSON.stringify(result), JSON.stringify(empty))
    assert.deepEqual([minted, called, closed], [1, 1, 1])
  })

  it('completes a real synthetic loopback WebSocket handshake and close', async () => {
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
        assert.equal(frame.method, 'vault.bitwarden.items')
        requests++
        peer.send(JSON.stringify({ jsonrpc: '2.0', id: frame.id, result: empty }))
      })
    })
    await once(server, 'listening')
    try {
      const context = vm.createContext({ URL, TextDecoder, TextEncoder, WebSocket, setTimeout, clearTimeout,
        window: { hermesDesktop: { getGatewayWsUrl: async () => ({ ok: true,
          wsUrl: `ws://127.0.0.1:${server.address().port}/api/ws?native_dial=synthetic&ticket=synthetic` }) } } })
      assert.equal(JSON.stringify(await vm.runInContext(probe, context)), JSON.stringify(empty))
      assert.equal(requests, 1)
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

describe('fork native smoke driver admission', () => {
  it('rejects wrong runtime identity and nonempty metadata', () => {
    expect(() => validateLiveIdentity({ platform: 'darwin', arch: 'arm64', commit: 'b'.repeat(40) }, { commit: 'a'.repeat(40) })).toThrow()
    expect(() => validateFeatureMetadata({ ...empty, identity: 'existing-profile' })).toThrow()
    expect(() => validateFeatureMetadata({ ...empty, items: [{ secret: 'not-a-live-secret' }] })).toThrow()
    expect(() => validateFeatureMetadata(empty)).not.toThrow()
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
