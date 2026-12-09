// Diagnostic-only Ubuntu adapter. Shared installed-app provenance checks stay unchanged.
import fs from 'node:fs'
import path from 'node:path'
import { createRequire } from 'node:module'
import { fileURLToPath } from 'node:url'

let phase = 'admission'
let visibleReady = false
let sandboxDisabled = false
const diagnosticPath = path.join(path.dirname(process.argv[2]), 'driver-diagnostic.json')
try {
  if (process.platform !== 'linux' || process.arch !== 'x64') throw new Error('Native target required')
  const spec = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'))
  if (spec.platform !== process.platform || spec.arch !== process.arch) throw new Error('Native target required')
  phase = 'dependencies'
  // Resolve the frozen tests-js workspace; no global or prepared.json dependency.
  const require = createRequire(new URL('../../tests-js/package.json', import.meta.url))
  const { _electron } = require('@playwright/test')
  const { pickAppWindow } = createRequire(import.meta.url)('../../tests/install/e2e-assets/update-ui.cjs')
  const { localBackendProcess, assertBackendOrigin } = await import('../../tests-js/scripts/desktop-smoke-process.ts')
  const { runDriver } = await import('./smoke-driver.mjs')
  async function readyWindow(app, log) {
    phase = 'window-ready'
    const page = await pickAppWindow(app, log)
    await page.emulateMedia({ reducedMotion: 'reduce' })
    const overlay = page.locator('[class*="z-(--z-connecting)"]')
    const skip = page.getByRole('button', { name: /continue without setup|skip setup|choose a provider later/i }).first()
    await Promise.race([overlay.waitFor({ state: 'hidden', timeout: 90_000 }),
      skip.waitFor({ state: 'visible', timeout: 90_000 })])
    if (await skip.isVisible()) await skip.click()
    await overlay.waitFor({ state: 'hidden', timeout: 90_000 })
    sandboxDisabled = await app.evaluate(({ app: electronApp }) => electronApp.commandLine.hasSwitch('no-sandbox'))
    if (sandboxDisabled) throw new Error('Installed launcher disabled sandbox')
    visibleReady = true
    phase = 'installed-checks'
    return page
  }
  phase = 'shared-driver'
  const launchInstalled = { launch: options => _electron.launch({
    ...options, executablePath: spec.launcher, chromiumSandbox: true,
  }) }
  await runDriver(spec, { _electron: launchInstalled, pickAppWindow: readyWindow,
    localBackendProcess, assertBackendOrigin }, { env: process.env, log: () => {} })
  phase = 'proof'
  fs.writeFileSync(spec.visualProof, JSON.stringify({ visibleReady, sandboxDisabled }), { flag: 'wx', mode: 0o600 })
  fs.writeFileSync(diagnosticPath, JSON.stringify({ diagnostic: 'passed', phase: 'complete', visibleReady, sandboxDisabled }),
    { flag: 'wx', mode: 0o600 })
} catch (error) {
  const known = new Map([
    ['Running installed paths differ from admitted native fork profile', 'installed-paths'],
    ['Running installed build identity differs from admitted package', 'installed-identity'],
    ['Running mutable root differs from admitted fork profile', 'mutable-root'],
    ['Installed launcher disabled sandbox', 'sandbox'],
    ['Installed app did not close', 'graceful-close'],
  ])
  for (const stage of ['listener', 'origin-check']) for (const kind of ['timeout', 'spawn', 'error'])
    known.set(`Native backend observer failed (${stage}; ${kind})`, `backend-${stage}-${kind}`)
  const category = [...known].find(([message]) => String(error?.message).includes(message))?.[1] ?? 'other'
  const sourceLines = []
  const filenames = new Map([
    [fileURLToPath(import.meta.url), 'ubuntu-diagnostic-driver.mjs'],
    [fileURLToPath(new URL('./smoke-driver.mjs', import.meta.url)), 'smoke-driver.mjs'],
  ])
  // Extract only line numbers of exact known sources, never exception text.
  for (const [filename, source] of filenames) {
    const escaped = filename.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
    for (const match of String(error?.stack).matchAll(new RegExp(`${escaped}:(\\d+):\\d+`, 'g')))
      sourceLines.push({ source, line: Number(match[1]) })
  }
  const diagnostic = { diagnostic: 'failed', phase, category, visibleReady, sandboxDisabled, sourceLines }
  fs.writeFileSync(diagnosticPath, JSON.stringify(diagnostic), { flag: 'wx', mode: 0o600 })
  process.exitCode = 1
}
