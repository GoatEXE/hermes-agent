import { customSign } from './batch-sign-binaries.mjs'
import { azureSignFile } from './sign-msix.mjs'

/** NSIS also asks the hook to sign the installer and its generated uninstaller. */
export async function signDistribution(configuration, packager, deps = {}) {
  if (configuration.path.toLowerCase().endsWith('.exe')) {
    await (deps.azureSignFile ?? azureSignFile)(configuration.path, packager)
  } else {
    await (deps.customSign ?? customSign)(configuration, packager)
  }
  return true
}
export { signDistribution as sign }
export default signDistribution
