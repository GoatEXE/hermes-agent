'use strict'

const path = require('node:path')

/** GitHub-only distribution policy shared by packaging and the baked runtime. */
function validateDistribution(value) {
  const fields = ['schemaVersion', 'type', 'repository', 'channel', 'requireSignatures', 'identity', 'isolation']
  if (!value || Object.keys(value).sort().join() !== fields.sort().join() || value.schemaVersion !== 1 ||
      value.type !== 'github-releases' || typeof value.requireSignatures !== 'boolean' ||
      !/^[A-Za-z0-9][A-Za-z0-9_-]*\/[A-Za-z0-9][A-Za-z0-9_.-]*$/.test(value.repository) ||
      !/^[a-z][a-z0-9-]{0,31}$/.test(value.channel)) throw new Error('Invalid distribution policy')
  const patterns = {
    appId: /^[a-z][a-z0-9-]*(?:\.[a-z][a-z0-9-]*){2,}$/,
    displayName: /^[A-Za-z][A-Za-z0-9 _-]{2,79}$/,
    appNamePascal: /^[A-Za-z][A-Za-z0-9]{2,49}$/,
    artifactNamePascal: /^[A-Za-z][A-Za-z0-9]{2,49}$/,
    windowsExecutableName: /^[A-Za-z][A-Za-z0-9-]{2,49}$/,
    cliName: /^[a-z][a-z0-9-]{2,49}$/,
  }
  if (!value.identity || Object.keys(value.identity).sort().join() !== Object.keys(patterns).sort().join() ||
      Object.entries(patterns).some(([key, pattern]) => typeof value.identity[key] !== 'string' || !pattern.test(value.identity[key])) ||
      !value.isolation || Object.keys(value.isolation).join() !== 'dataDirSuffix' ||
      typeof value.isolation.dataDirSuffix !== 'string' || !/^-[a-z][a-z0-9-]{2,49}$/.test(value.isolation.dataDirSuffix)) {
    throw new Error('Invalid distribution identity/isolation')
  }
  return value
}

function distributionIdentity(raw) {
  const config = validateDistribution(raw)
  return { ...config.identity, store: false, light: false, channel: config.channel,
    msixAppIdWithOrg: config.identity.appNamePascal, token: config.identity.appId }
}

function distributionProvider(raw) {
  const config = validateDistribution(raw)
  const [owner, repo] = config.repository.split('/')
  return { provider: 'github', owner, repo, channel: config.channel }
}

function distributionBuilderConfig(official, raw, format, platform = process.platform) {
  const config = validateDistribution(raw)
  const identity = distributionIdentity(config)
  if (!['nsis', 'zip', 'dmg', 'AppImage'].includes(format)) throw new Error('Invalid distribution package format')
  const portable = platform === 'win32' && format === 'zip'
  const publish = portable || format === 'AppImage' ? null : [distributionProvider(config)]
  const win = { ...official.win, target: [format], executableName: identity.windowsExecutableName,
    extraResources: [], verifyUpdateCodeSignature: config.requireSignatures }
  if (!config.requireSignatures) win.sign = false
  else if (format === 'nsis') {
    if (!win.sign?.publisherName) throw new Error('Signed NSIS distribution requires a configured publisher and signer')
    win.sign = { ...win.sign, sign: './scripts/sign-distribution.mjs' }
  }
  return {
    ...official, appId: identity.appId, productName: identity.displayName,
    executableName: identity.displayName, publish, forceCodeSigning: config.requireSignatures,
    protocols: [{ name: `${identity.displayName} Protocol`, schemes: [identity.cliName] }],
    artifactName: `${identity.artifactNamePascal}-\${version}-\${os}-\${arch}${portable ? '-portable' : ''}.\${ext}`,
    extraMetadata: { ...official.extraMetadata, name: identity.appNamePascal,
      productName: identity.displayName, desktopName: identity.appId },
    // NSIS builds have no App Installer registration, aliases or Store metadata.
    beforeBuild: async () => false,
    win,
    ...(!config.requireSignatures && platform === 'darwin' ? {
      // This module also ships in the runtime; resolve build-only helpers here.
      afterPack: require(path.join(__dirname, 'scripts/mac-sign.mjs')).createAdHocMacAfterPack(
        typeof official.afterPack === 'function' ? official.afterPack
        : require(path.resolve(__dirname, official.afterPack)).default, official.mac.sign),
      afterSign: undefined,
      artifactBuildCompleted: undefined,
    } : {}),
    linux: { ...official.linux, publish: null },
    nsis: { oneClick: false, perMachine: false, allowToChangeInstallationDirectory: true,
      differentialPackage: true, deleteAppDataOnUninstall: false },
    mac: { ...official.mac, publish, extendInfo: { ...official.mac.extendInfo,
      CFBundleDisplayName: identity.displayName, CFBundleName: identity.displayName,
      CFBundleExecutable: identity.displayName },
      ...(!config.requireSignatures ? { sign: { identity: '-' } } : {}) },
    dmg: { ...official.dmg, ...(!config.requireSignatures ? { sign: false } : {}), title: `${identity.displayName} Installer`, writeUpdateInfo: true },
  }
}

function distributionStamp(built, metadata, platform) {
  const config = validateDistribution(metadata.config)
  if (!/^[a-f0-9]{64}$/.test(metadata.configSha256) || !['nsis', 'zip', 'dmg', 'AppImage'].includes(metadata.format) ||
      built.payload !== 'bundled' || !['win32', 'darwin', 'linux'].includes(platform)) throw new Error('Invalid distribution stamp')
  const portable = platform === 'win32' && metadata.format === 'zip'
  const result = { ...built, source: 'build', branch: null, tag: `v${built.displayVersion}`,
    updateMechanism: config.requireSignatures && !portable && platform !== 'linux' ? 'electron-updater' : 'external',
    releaseDistribution: { ...metadata, signingStatus: config.requireSignatures ? 'required' : 'unsigned-manual-preview' } }
  delete result.receiverProtocol
  delete result.channelBuild
  if (!config.requireSignatures) delete result.signedDmg
  return result
}

module.exports = { validateDistribution, distributionIdentity, distributionProvider, distributionBuilderConfig, distributionStamp }
