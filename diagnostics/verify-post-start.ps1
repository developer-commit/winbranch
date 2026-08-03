$ErrorActionPreference = 'Stop'
$hotfix = Get-HotFix -Id 'KB5008212' -ErrorAction Stop
$version = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
[pscustomobject]@{
    kb = $hotfix.HotFixID
    installed = $true
    build = $version.CurrentBuild
    ubr = $version.UBR
    computer_name = $env:COMPUTERNAME
} | ConvertTo-Json -Compress
