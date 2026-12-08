# Read native known folders without changing registry, environment or profiles.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$option = [Environment+SpecialFolderOption]::DoNotVerify
@{
    home = [Environment]::GetFolderPath([Environment+SpecialFolder]::UserProfile, $option)
    localAppData = [Environment]::GetFolderPath([Environment+SpecialFolder]::LocalApplicationData, $option)
    appData = [Environment]::GetFolderPath([Environment+SpecialFolder]::ApplicationData, $option)
} | ConvertTo-Json -Compress
