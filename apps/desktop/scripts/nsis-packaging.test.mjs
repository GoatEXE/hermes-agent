import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { createRequire } from 'node:module'
import { pathToFileURL } from 'node:url'
import { afterEach, expect, it, vi } from 'vitest'
import { prepareNsisToolset, NSIS_SUPPLIER } from './nsis-packaging.mjs'
const roots = []
afterEach(() => roots.splice(0).forEach(root => fs.rmSync(root, { recursive: true, force: true })))

it('admits the installed builder exact NSIS hash and stages its acquired tools in the receipt root', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'nsis-supplier-'))
  roots.push(root)
  const cached = path.join(root, 'cache/nsis')
  const out = path.join(root, 'prepared')
  fs.mkdirSync(cached, { recursive: true })
  fs.writeFileSync(path.join(cached, 'makensis.cmd'), 'supplier fixture')
  const require = createRequire(import.meta.url)
  const entry = require.resolve('app-builder-lib')
  const actual = await import(pathToFileURL(path.join(path.dirname(entry), 'toolsets/nsis.js')).href)
  const acquire = vi.fn(async () => ({ path: path.join(cached, 'makensis.cmd') }))
  const result = await prepareNsisToolset({ out, resourcesDir: root,
    load: async () => ({ ...actual, getMakeNsisPath: acquire }) })
  expect(actual.nsisChecksums[NSIS_SUPPLIER.version][NSIS_SUPPLIER.file]).toBe(NSIS_SUPPLIER.sha256)
  expect(acquire).toHaveBeenCalledWith(NSIS_SUPPLIER.version, root)
  expect(fs.readFileSync(path.join(result, 'makensis.cmd'), 'utf8')).toBe('supplier fixture')
  expect(result.startsWith(out + path.sep)).toBe(true)
})
