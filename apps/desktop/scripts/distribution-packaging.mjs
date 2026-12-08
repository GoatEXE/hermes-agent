import fs from 'node:fs'
import path from 'node:path'
import { createHash } from 'node:crypto'
import distributionPolicy from '../distribution.cjs'

/** Read the exact bytes bound by the prepared request, never an ambient env flag. */
export function readDistributionInput(file, expectedSha256) {
  const bytes = fs.readFileSync(file)
  const sha256 = createHash('sha256').update(bytes).digest('hex')
  if (expectedSha256 !== undefined && sha256 !== expectedSha256) throw new Error('Distribution config changed; prepare again')
  const config = distributionPolicy.validateDistribution(JSON.parse(bytes.toString('utf8')))
  return { path: path.resolve(file), sha256, config }
}

/** Deterministic adapter around the central config; no second packaging recipe. */
export function writeDistributionBuilderConfig(source, out, input, format) {
  readDistributionInput(input.path, input.sha256)
  const file = path.join(out, `distribution-${format}.config.cjs`)
  const module = path.join(source, 'apps/desktop/distribution.cjs')
  const official = path.join(source, 'apps/desktop/electron-builder.config.cjs')
  fs.mkdirSync(out, { recursive: true })
  fs.writeFileSync(file, `'use strict'\nmodule.exports = require(${JSON.stringify(module)}).distributionBuilderConfig(\n` +
    `require(${JSON.stringify(official)}), ${JSON.stringify(input.config)}, ${JSON.stringify(format)})\n`)
  return file
}
