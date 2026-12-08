import type { InstallStamp } from './install-stamp'

/** Fork launchers have no standalone isolation bootstrap. Keep them inside the bundle. */
export function withExternalCliProvisioning(
  stamp: Pick<InstallStamp, 'releaseDistribution'> | null,
  provision: () => void
): void {
  if (stamp?.releaseDistribution) {
    return
  }

  provision()
}
