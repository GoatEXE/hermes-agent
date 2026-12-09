import type { Configuration } from 'app-builder-lib'

import type ProductIdentity from './product-identity.cjs'

export interface DistributionConfig {
  schemaVersion: 1
  type: 'github-releases'
  repository: string
  channel: string
  requireSignatures: boolean
  identity: Pick<typeof ProductIdentity, 'appId' | 'displayName' | 'appNamePascal' | 'artifactNamePascal' | 'windowsExecutableName' | 'cliName'>
  isolation: { dataDirSuffix: string }
}
export interface ReleaseDistribution {
  config: DistributionConfig
  configSha256: string
  format: 'nsis' | 'zip' | 'dmg' | 'AppImage' | 'deb'
  signingStatus: 'required' | 'unsigned-manual-preview'
}
export function validateDistribution(value: unknown): DistributionConfig
export function distributionIdentity(config: DistributionConfig): typeof ProductIdentity
export function distributionProvider(config: DistributionConfig): { provider: 'github'; owner: string; repo: string; channel: string }
export function distributionBuilderConfig(official: Configuration, config: DistributionConfig, format: string, platform?: string): Configuration
export function distributionStamp(built: object, metadata: Omit<ReleaseDistribution, 'signingStatus'>, platform: string): object
