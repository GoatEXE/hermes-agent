import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { createRequire } from 'node:module'
import { afterEach, expect, it } from 'vitest'
import { readDistributionInput, writeDistributionBuilderConfig } from './distribution-packaging.mjs'

const roots = []
afterEach(() => roots.splice(0).forEach(root => fs.rmSync(root, { recursive: true, force: true })))
const config = {
  schemaVersion: 1, type: 'github-releases', repository: 'Example/preview', channel: 'nightly', requireSignatures: false,
  identity: { appId: 'com.example.preview', displayName: 'Example Preview', appNamePascal: 'ExamplePreview',
    artifactNamePascal: 'ExamplePreview', windowsExecutableName: 'example-preview', cliName: 'example-preview' },
  isolation: { dataDirSuffix: '-example-preview' }
}

it('generates the actual builder config from admitted bytes and refuses changed config', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'distribution-builder-'))
  roots.push(root)
  const file = path.join(root, 'distribution.json')
  fs.writeFileSync(file, JSON.stringify(config))
  const input = readDistributionInput(file)
  const output = writeDistributionBuilderConfig(path.resolve(import.meta.dirname, '../../..'), root, input, 'nsis')
  const built = createRequire(import.meta.url)(output)
  expect(built.publish).toEqual([{ provider: 'github', owner: 'Example', repo: 'preview', channel: 'nightly' }])
  expect(built.win.target).toEqual(['nsis'])
  expect(built.extraMetadata.productName).toBe('Example Preview')
  fs.writeFileSync(file, JSON.stringify({ ...config, repository: 'Other/repo' }))
  expect(() => readDistributionInput(file, input.sha256)).toThrow('changed')
})
