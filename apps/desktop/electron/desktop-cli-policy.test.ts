import assert from 'node:assert/strict'
import * as fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

import { test } from 'vitest'

import { provisionCliLinks } from './cli-provision'
import * as policy from './desktop-cli-policy'
import type { InstallStamp } from './install-stamp'

test.skipIf(process.platform === 'win32')('fork desktop refuses external CLI provisioning without touching existing aliases; official still provisions', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'fork-cli-policy-'))

  try {
    const binDir = path.join(root, 'home', '.local', 'bin')
    const payloadBin = path.join(root, 'agent-payload', 'bin')
    fs.mkdirSync(binDir, { recursive: true })
    fs.mkdirSync(payloadBin, { recursive: true })
    const command = path.join(payloadBin, 'example-preview')
    fs.writeFileSync(command, 'internal bundled launcher')
    const existing = path.join(binDir, 'hermes')
    fs.symlinkSync(command, existing)
    let provisions = 0

    const provision = () => {
      provisions += 1
      provisionCliLinks({ hermes: command }, binDir, () => {})
    }

    const stamp: Pick<InstallStamp, 'releaseDistribution'> = { releaseDistribution: {
      config: {
        schemaVersion: 1, type: 'github-releases', repository: 'Example/preview', channel: 'nightly',
        requireSignatures: false,
        identity: { appId: 'com.example.preview', displayName: 'Example Preview', appNamePascal: 'ExamplePreview',
          artifactNamePascal: 'ExamplePreview', windowsExecutableName: 'example-preview', cliName: 'example-preview' },
        isolation: { dataDirSuffix: '-example-preview' }
      }, configSha256: 'b'.repeat(64), format: 'dmg', signingStatus: 'unsigned-manual-preview'
    } }

    policy.withExternalCliProvisioning(stamp, provision)
    assert.equal(provisions, 0)
    assert.deepEqual(fs.readdirSync(binDir), ['hermes'])
    assert.equal(fs.readlinkSync(existing), command)
    assert.equal(fs.readFileSync(command, 'utf8'), 'internal bundled launcher')

    for (const official of [null, {}]) {
      policy.withExternalCliProvisioning(official, provision)
    }

    assert.equal(provisions, 2)
    assert.equal(fs.readlinkSync(path.join(binDir, 'example-preview')), command)
    assert.equal(fs.readlinkSync(existing), command)
  } finally {
    fs.rmSync(root, { recursive: true, force: true })
  }
})
