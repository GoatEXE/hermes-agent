import fs from 'node:fs'
import path from 'node:path'

// This is the unified bundle exported by the lock-pinned app-builder-lib 27.0.0-alpha.6.
export const NSIS_SUPPLIER = Object.freeze({ version: '1.2.1', file: 'nsis-bundle-3.12.tar.gz',
  sha256: '56997fdefe25e7928a1a68b4583d08b240b66cf660234053b20131a74cc082f4' })

export async function prepareNsisToolset({ out, resourcesDir, load }) {
  const supplier = await load('toolsets/nsis.js')
  if (supplier.nsisChecksums[NSIS_SUPPLIER.version]?.[NSIS_SUPPLIER.file] !== NSIS_SUPPLIER.sha256) {
    throw new Error('The pinned NSIS supplier/hash is not admitted by this builder')
  }
  // The builder supplier verifies the archive hash; packaging later sees only this local tree.
  const compiler = await supplier.getMakeNsisPath(NSIS_SUPPLIER.version, resourcesDir)
  const destination = path.join(out, 'nsis')
  fs.cpSync(path.dirname(compiler.path), destination, { recursive: true, verbatimSymlinks: true })
  return destination
}
