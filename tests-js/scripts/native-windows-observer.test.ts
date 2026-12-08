import { spawn, spawnSync, type SpawnSyncReturns } from 'node:child_process'
import { once } from 'node:events'
// Synthetic protocol contracts; these do not constitute native Windows proof.
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

import { afterEach, expect, test } from 'vitest'

import { assertBackendOrigin, localBackendProcess, processStartTime } from './desktop-smoke-process.ts'
import { createNativeWindowsObserver, type ObserverTransport } from './native-windows-observer.ts'

// Native-only: real child process and TCP tables, with no PowerShell on the observer PATH.
test.runIf(process.platform === 'win32').each(['127.0.0.1', '::1'])('native bundled observer binds and revalidates %s without CIM', async address => {
  const python = process.env.HERMES_PYTHON
  expect(python && path.isAbsolute(python)).toBe(true)

  const discovery = spawnSync(python!, ['-B', '-c',
    'import json,pathlib,sys,psutil; print(json.dumps(dict(scope="bundled",python=str(pathlib.Path(sys.executable).resolve()),sitePackages=str(pathlib.Path(psutil.__file__).resolve().parent.parent))))'],
  { encoding: 'utf8', timeout: 30_000 })

  expect(discovery.status).toBe(0)
  const emptyPath = descriptor().sitePackages

  const run: ObserverTransport = (command, args, options) => spawnSync(command, args,
    { ...options, env: { ...process.env, PATH: emptyPath } })

  const observer = createNativeWindowsObserver(JSON.parse(discovery.stdout), run)

  const child = spawn(process.execPath, ['-e', `require('net').createServer().listen(0,${JSON.stringify(address)},function(){console.log(this.address().port)})`],
    { stdio: ['ignore', 'pipe', 'pipe'] })

  try {
    const [data] = await once(child.stdout!, 'data')
    const port = Number(String(data).trim())
    const backend = localBackendProcess(port, process.pid, undefined, observer)
    expect(backend.pid).toBe(child.pid)
    expect(backend.parentPid).toBe(process.pid)
    expect(fs.realpathSync(backend.executable)).toBe(fs.realpathSync(process.execPath))
    expect(backend.command).toBe('')
    expect(processStartTime(backend.pid, observer)).toBeGreaterThan(0)
    expect(() => localBackendProcess(port, child.pid!, undefined, observer)).toThrow('found 0')
    expect(() => assertBackendOrigin(backend, emptyPath, 'bundled')).toThrow('agent-payload')
    expect(() => assertBackendOrigin(backend, emptyPath, 'source')).toThrow('bundled')
    const exited = once(child, 'exit')
    child.kill()
    await exited
    expect(observer.listeners(port)).toEqual([])
    expect(() => observer.detail(backend.pid)).toThrow(/^Windows observer:/)
  } finally {
    if (child.exitCode === null && child.signalCode === null) {
      const exited = once(child, 'exit'); child.kill(); await exited
    }
  }
}, 120_000)

const directories: string[] = []
afterEach((): void => { for (const dir of directories.splice(0)) {fs.rmSync(dir, { recursive: true, force: true })} })

function descriptor(): { python: string; sitePackages: string; scope: 'bundled' } {
  const sitePackages = fs.mkdtempSync(path.join(os.tmpdir(), 'observer-protocol-'))
  directories.push(sitePackages)

  return { python: process.execPath, sitePackages, scope: 'bundled' }
}

function response(stdout: string): SpawnSyncReturns<string> {
  return { pid: 0, output: [], stdout, stderr: '', status: 0, signal: null }
}

test('runs only the explicit interpreter with isolated fixed-script protocol and private pipes', (): void => {
  const desc = descriptor()

  const run: ObserverTransport = (python, args, options) => {
    expect(python).toBe(fs.realpathSync(desc.python))
    expect(args.slice(0, 3)).toEqual(['-I', '-S', '-B'])
    expect(path.basename(args[3])).toBe('windows-native-observer.py')
    expect(args[4]).toBe(fs.realpathSync(desc.sitePackages))
    expect(options).toMatchObject({ timeout: 30_000, maxBuffer: 1048576, windowsHide: true,
      encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'], input: '{"op":"topology"}' })

    return response('{"ok":true,"result":[{"pid":7,"parentPid":3}]}')
  }

  expect(createNativeWindowsObserver(desc, run).topology()).toEqual([{ pid: 7, parentPid: 3 }])
})

test.each(['not-json', '{"ok":true,"result":[{"pid":null,"parentPid":3}]}',
  '{"ok":true,"result":[{"pid":7,"parentPid":3,"private":"secret"}]}', 'x'.repeat(1048577)])(
  'rejects malformed or excessive private responses without their data', (raw): void => {
    const run: ObserverTransport = () => response(raw)
    expect(() => createNativeWindowsObserver(descriptor(), run).topology()).toThrow(/^Windows observer: (protocol|bounds)$/)
  })

test('never falls back after timeout and never exposes subprocess error or stderr', (): void => {
  let called = 0

  const run: ObserverTransport = () => {
    called++

    return { ...response('private-json'), stderr: 'private-token', status: null,
      error: Object.assign(new Error('private-argv-path'), { code: 'ETIMEDOUT' }) }
  }

  expect(() => createNativeWindowsObserver(descriptor(), run).topology()).toThrow('Windows observer: timeout')
  expect(called).toBe(1)
})

test('timeout has a fixed machine category usable by existing diagnostic boundaries', (): void => {
  const run: ObserverTransport = () => ({ ...response(''), status: null,
    error: Object.assign(new Error('private'), { code: 'ETIMEDOUT' }) })

  try {
    createNativeWindowsObserver(descriptor(), run).topology()
    throw new Error('expected rejection')
  } catch (error) {
    expect(error).toMatchObject({ message: 'Windows observer: timeout', code: 'ETIMEDOUT' })
  }
})

test('rejects nonfinite creation time, wrong selected pid and unknown TCP owner', (): void => {
  for (const result of [
    { pid: 7, parentPid: 3, executable: '/private/exe', createTime: null },
    { pid: 8, parentPid: 3, executable: '/private/exe', createTime: 1700000000 },
  ]) {
    const run: ObserverTransport = () => response(JSON.stringify({ ok: true, result }))
    expect(() => createNativeWindowsObserver(descriptor(), run).detail(7)).toThrow('Windows observer: protocol')
  }

  const run: ObserverTransport = () => response('{"ok":true,"result":[{"pid":null,"address":"::1","family":6}]}')
  expect(() => createNativeWindowsObserver(descriptor(), run).listeners(1234)).toThrow('Windows observer: protocol')
})

test('fixed provider error categories survive without retaining private response data', (): void => {
  const run: ObserverTransport = () => ({ ...response('{"ok":false,"error":"unavailable"}'), status: 1 })
  expect(() => createNativeWindowsObserver(descriptor(), run).detail(7)).toThrow('Windows observer: unavailable')
})

test.each(['unavailable', 'private-error'])('exposes only a typed allowlisted provider category: %s', category => {
  const run: ObserverTransport = () => ({ ...response(JSON.stringify({ ok: false, error: category })), status: 1 })

  try {
    createNativeWindowsObserver(descriptor(), run).detail(7)
    throw new Error('expected rejection')
  } catch (error) {
    expect(error).toMatchObject({ observerCategory: category === 'unavailable' ? 'unavailable' : 'protocol' })
    expect(String(error)).not.toContain('private-error')
  }
})

test('deduplicates dual-stack ownership without losing competing owners', (): void => {
  const run: ObserverTransport = () => response(JSON.stringify({ ok: true, result: [
    { pid: 7, address: '127.0.0.1', family: 4 }, { pid: 7, address: '::1', family: 6 },
    { pid: 8, address: '0.0.0.0', family: 4 },
  ] }))

  expect(createNativeWindowsObserver(descriptor(), run).listeners(1234)).toEqual([7, 8])
})

test('refuses source scope or missing runtime without touching a transport', (): void => {
  let called = false

  const run: ObserverTransport = () => { called = true;

 return response('') }

  expect(() => createNativeWindowsObserver({ ...descriptor(), scope: 'source' }, run)).toThrow('Windows observer: origin')
  expect(() => createNativeWindowsObserver({ ...descriptor(), python: '/nonexistent/private' }, run)).toThrow('Windows observer: origin')
  expect(called).toBe(false)
})
