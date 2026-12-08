import assert from 'node:assert/strict'

import { test } from 'vitest'

import { buildStampPayload } from '../scripts/write-build-stamp.mjs'

import * as deepLinks from './deep-link-protocol'
import { handleLaunchDeepLink, registerDeepLinkProtocol } from './deep-link-protocol'
import { handleSecondInstance } from './main-window-lifecycle'

test('baked fork metadata owns registration, argv acceptance and queued URL reconstruction', () => {
  const stamp = Reflect.apply(buildStampPayload, undefined, [
    { commit: 'a'.repeat(40), dirty: false, source: 'ci' },
    { HERMES_DESKTOP_VARIANT: 'bundled', HERMES_PAYLOAD_VERSION: '1.2.3' }, 'darwin',
    { runtime: { commands: { hermes: 'bin/example-preview' } } },
    { config: {
      schemaVersion: 1, type: 'github-releases', repository: 'Example/preview', channel: 'nightly',
      requireSignatures: false,
      identity: { appId: 'com.example.preview', displayName: 'Example Preview', appNamePascal: 'ExamplePreview',
        artifactNamePascal: 'ExamplePreview', windowsExecutableName: 'example-preview', cliName: 'example-preview' },
      isolation: { dataDirSuffix: '-example-preview' }
    }, configSha256: 'b'.repeat(64), format: 'dmg' }
  ])

  for (const dev of [false, true]) {
    const { protocol, schemes } = deepLinks.resolveDeepLinkPolicy(stamp, dev)
    const calls: unknown[][] = []
    registerDeepLinkProtocol({
      app: { setAsDefaultProtocolClient: (...args) => {
        calls.push(args)

        return true
      } },
      protocol, env: {}, defaultApp: false, argv: [], execPath: '/app', resolve: entry => entry, log: () => {}
    })
    assert.deepEqual(calls, [['example-preview']])
    const url = 'example-preview://launch'
    assert.equal(deepLinks.extractDeepLink(['app', 'hermes://launch', 'hermes-dev://launch', url], schemes), url)
    assert.equal(deepLinks.extractDeepLink(['hermes://launch', 'hermes-dev://launch'], schemes), null)
    assert.equal(handleLaunchDeepLink(url, schemes, { ready: false, activate: () => {} }), true)
    assert.equal(handleLaunchDeepLink('hermes://launch', schemes, { ready: false, activate: () => {} }), false)
    const queued = deepLinks.queuedDeepLinkUrl({ kind: 'plugin', name: 'a/b', params: { repo: 'Example/test' } }, protocol)
    assert.equal(queued, 'example-preview://plugin/a%2Fb?repo=Example%2Ftest')
    assert.equal(deepLinks.extractDeepLink([queued], schemes), queued)
    const delivered: string[] = []
    handleSecondInstance(['app', '--close-preview', 'hermes://launch', url], {
      mainWindow: null, launchGuard: null, deepLinkSchemes: schemes,
      handleDeepLink: link => { delivered.push(link) }, createWindow: () => {}, focusWindow: () => {}, log: () => {}
    })
    assert.deepEqual(delivered, ['example-preview://close-preview', url])
  }

  assert.deepEqual(deepLinks.resolveDeepLinkPolicy(null, false), { protocol: 'hermes', schemes: ['hermes'] })
  assert.deepEqual(deepLinks.resolveDeepLinkPolicy(null, true), { protocol: 'hermes-dev', schemes: ['hermes-dev', 'hermes'] })
})

function run(env: NodeJS.ProcessEnv, defaultApp = true) {
  const calls: unknown[][] = []
  const log: string[] = []
  registerDeepLinkProtocol({
    app: { setAsDefaultProtocolClient: (...args: unknown[]) => { calls.push(args);

 return true } },
    protocol: 'hermes',
    env,
    defaultApp,
    argv: ['/electron', '.'],
    execPath: '/electron',
    resolve: entry => `/checkout/${entry}`,
    log: line => log.push(line)
  })

  return { calls, log }
}

test('the E2E/dev guard leaves the OS hermes:// handler untouched; normal launches still register', () => {
  const skipped = run({ HERMES_DESKTOP_SKIP_PROTOCOL_REGISTRATION: '1' })
  assert.deepEqual(skipped.calls, [])
  assert.match(skipped.log.join('\n'), /registration skipped/)

  assert.deepEqual(run({}).calls, [['hermes', '/electron', ['/checkout/.']]])
  assert.deepEqual(run({}, false).calls, [['hermes']])
})

function launch(url: string, ready = true) {
  let activated = 0
  const handled = handleLaunchDeepLink(url, ['hermes-dev', 'hermes'], { ready, activate: () => { activated += 1 } })

  return { handled, activated }
}

test('hermes://launch only focuses the app, whatever it carries, malformed tails included', () => {
  for (const url of ['hermes://launch', 'hermes://launch/', 'hermes://launch/chat/new?prompt=rm%20-rf', 'hermes://launch/%', 'hermes-dev://launch?x=1']) {
    assert.deepEqual(launch(url), { handled: true, activated: 1 }, url)
  }

  // A window still booting reveals itself; the link is consumed without an early show.
  assert.deepEqual(launch('hermes://launch', false), { handled: true, activated: 0 })

  for (const url of ['hermes://', 'hermes://open/launch', 'hermes://plugin/install?repo=launch', 'hermes://launcher', 'hermes://close-preview', 'other://launch', 'not a url']) {
    assert.deepEqual(launch(url), { handled: false, activated: 0 }, url)
  }
})
