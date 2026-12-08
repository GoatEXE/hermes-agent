# Read native known folders without changing registry, environment or profiles.
# Fixed stderr phases distinguish engine startup, native calls and module loading.
[Console]::Error.WriteLine('[known-folders] script-started')
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
[Console]::Error.WriteLine('[known-folders] encoding')
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$option = [Environment+SpecialFolderOption]::DoNotVerify
[Console]::Error.WriteLine('[known-folders] home')
$nativeHome = [Environment]::GetFolderPath([Environment+SpecialFolder]::UserProfile, $option)
[Console]::Error.WriteLine('[known-folders] local-app-data')
$nativeLocal = [Environment]::GetFolderPath([Environment+SpecialFolder]::LocalApplicationData, $option)
[Console]::Error.WriteLine('[known-folders] app-data')
$nativeRoaming = [Environment]::GetFolderPath([Environment+SpecialFolder]::ApplicationData, $option)
[Console]::Error.WriteLine('[known-folders] json')
@{
    home = $nativeHome
    localAppData = $nativeLocal
    appData = $nativeRoaming
} | ConvertTo-Json -Compress
[Console]::Error.WriteLine('[known-folders] complete')
