// Bundled-only Windows observer transport. No app-reported runtime, argv or environment data.
import { spawnSync, type SpawnSyncOptionsWithStringEncoding, type SpawnSyncReturns } from 'node:child_process'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

import { z } from 'zod'

const pidSchema = z.number().int().positive().max(0xffffffff)
const topologySchema = z.array(z.strictObject({ pid: pidSchema, parentPid: z.number().int().min(0).max(0xffffffff) })).max(16384)

const detailSchema = z.strictObject({ pid: pidSchema, parentPid: z.number().int().min(0).max(0xffffffff),
  executable: z.string().min(1).max(32768).refine(path.isAbsolute), createTime: z.number().finite().positive() })

const listenersSchema = z.array(z.strictObject({ pid: pidSchema, address: z.string().min(1).max(128),
  family: z.union([z.literal(4), z.literal(6)]) })).max(16384)

const descriptorSchema = z.strictObject({ python: z.string().min(1).max(32768).refine(path.isAbsolute),
  sitePackages: z.string().min(1).max(32768).refine(path.isAbsolute), scope: z.literal('bundled') })

export interface WindowsProcessDetail {
  pid: number
  parentPid: number
  executable: string
  createTime: number
}
export interface NativeWindowsObserver {
  readonly scope: 'bundled'
  topology: () => Array<{ pid: number; parentPid: number }>
  detail: (pid: number) => WindowsProcessDetail
  listeners: (port: number) => number[]
}
export type ObserverTransport = (command: string, args: string[], options: SpawnSyncOptionsWithStringEncoding) => SpawnSyncReturns<string>

export type ObserverFailureCategory = 'query' | 'platform' | 'origin' | 'bounds' | 'unavailable' | 'spawn' | 'timeout' | 'protocol'

function failure(category: ObserverFailureCategory): Error & { observerCategory: ObserverFailureCategory } {
  return Object.assign(new Error(`Windows observer: ${category}`), { observerCategory: category },
    category === 'timeout' ? { code: 'ETIMEDOUT' } : {})
}

function observe(descriptor: z.infer<typeof descriptorSchema>, query: object, run: ObserverTransport): unknown {
  let result: SpawnSyncReturns<string>

  try {
    const script = fileURLToPath(new URL('../../tests/install/e2e-assets/windows-native-observer.py', import.meta.url))
    result = run(descriptor.python, ['-I', '-S', '-B', script, descriptor.sitePackages], {
      input: JSON.stringify(query), encoding: 'utf8', timeout: 30_000, maxBuffer: 1048576,
      windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'],
    })
  } catch {
    throw failure('spawn')
  }

  if (result.error) {
    const code = (result.error as NodeJS.ErrnoException).code
    throw failure(code === 'ETIMEDOUT' ? 'timeout' : code === 'ENOBUFS' ? 'bounds' : 'spawn')
  }

  if (typeof result.stdout !== 'string' || Buffer.byteLength(result.stdout) > 1048576
      || typeof result.stderr !== 'string' || Buffer.byteLength(result.stderr) > 4096) {throw failure('bounds')}

  if (result.signal || result.stderr) {throw failure('protocol')}

  let parsed: unknown

  try {
    parsed = JSON.parse(result.stdout)
  } catch {
    // Never attach parse errors as a cause: they can contain private JSON.
    throw failure('protocol')
  }

  const envelope = z.union([
    z.strictObject({ ok: z.literal(true), result: z.unknown() }),
    z.strictObject({ ok: z.literal(false), error: z.enum(['query', 'platform', 'origin', 'bounds', 'unavailable']) }),
  ]).safeParse(parsed)

  if (!envelope.success) {throw failure('protocol')}

  if (!envelope.data.ok) {throw failure(envelope.data.error)}

  if (result.status !== 0) {throw failure('protocol')}

  return envelope.data.result
}

function validated<T>(schema: z.ZodType<T>, value: unknown): T {
  const result = schema.safeParse(value)

  if (!result.success) {throw failure('protocol')}

  return result.data
}

export function createNativeWindowsObserver(input: unknown, run: ObserverTransport = spawnSync): NativeWindowsObserver {
  let descriptor: z.infer<typeof descriptorSchema>

  try {
    descriptor = descriptorSchema.parse(input)
    descriptor = { ...descriptor, python: fs.realpathSync(descriptor.python), sitePackages: fs.realpathSync(descriptor.sitePackages) }

    if (!fs.statSync(descriptor.python).isFile() || !fs.statSync(descriptor.sitePackages).isDirectory()) {throw failure('origin')}
  } catch {
    throw failure('origin')
  }

  return {
    scope: 'bundled',
    topology: (): Array<{ pid: number; parentPid: number }> => validated(topologySchema, observe(descriptor, { op: 'topology' }, run)),
    detail: (pid: number): WindowsProcessDetail => {
      if (!pidSchema.safeParse(pid).success) {throw failure('protocol')}
      const detail = validated(detailSchema, observe(descriptor, { op: 'detail', pid }, run))

      if (detail.pid !== pid) {throw failure('protocol')}

      return detail
    },
    listeners: (port: number): number[] => {
      if (!Number.isInteger(port) || port < 1 || port > 65535) {throw failure('protocol')}
      const rows = validated(listenersSchema, observe(descriptor, { op: 'listeners', port }, run))

      return [...new Set(rows.map(row => row.pid))].sort((left, right) => left - right)
    },
  }
}
