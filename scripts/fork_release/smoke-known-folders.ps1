# Read native known folders without changing registry, environment or profiles.
function ConvertTo-KnownFolderJson([hashtable]$Folders) {
    # Avoid Utility-module discovery/loading in the minimal probe environment.
    # Use the .NET Framework serializer directly, including its JSON escaping.
    $null = [Reflection.Assembly]::Load('System.Web.Extensions, Version=4.0.0.0, Culture=neutral, PublicKeyToken=31bf3856ad364e35')
    return [System.Web.Script.Serialization.JavaScriptSerializer]::new().Serialize($Folders)
}

# Fixed stderr phases distinguish engine startup, native calls and serialization.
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
ConvertTo-KnownFolderJson @{
    home = $nativeHome
    localAppData = $nativeLocal
    appData = $nativeRoaming
}
[Console]::Error.WriteLine('[known-folders] complete')
