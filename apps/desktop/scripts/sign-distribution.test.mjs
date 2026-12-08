import { expect, it, vi } from 'vitest'
import { signDistribution } from './sign-distribution.mjs'

it('signs NSIS installer and uninstaller EXEs rather than acknowledging an unsigned artifact', async () => {
  const sign = vi.fn()
  const batch = vi.fn()
  const packager = {}
  for (const file of ['release/PreviewSetup.exe', 'build/__uninstaller-nsis-example.exe']) {
    await signDistribution({ path: file }, packager, { azureSignFile: sign, customSign: batch })
    expect(sign).toHaveBeenCalledWith(file, packager)
  }
  expect(batch).not.toHaveBeenCalled()
})

it('propagates signature failures instead of returning a successful signing verdict', async () => {
  await expect(signDistribution({ path: 'release/PreviewSetup.exe' }, {},
    { azureSignFile: async () => { throw new Error('signer unavailable') } })).rejects.toThrow('signer unavailable')
})
