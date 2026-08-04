$ErrorActionPreference = 'Stop'
$root = 'C:\WinBranchProbe'
$registry = 'HKLM:\SOFTWARE\WinBranchProbe'
if (-not (Test-Path -LiteralPath (Join-Path $root 'branch.txt'))) {
    throw 'branch probe is missing'
}
New-Item -ItemType Directory -Path (Join-Path $root 'CloneTarget') -Force | Out-Null
$cloneTargetGuid = [guid]::NewGuid().ToString('D')
Set-Content -LiteralPath (Join-Path $root 'CloneTarget\only-here.txt') -Value $cloneTargetGuid -Encoding UTF8
if (-not (Test-Path -LiteralPath $registry)) {
    New-Item -Path $registry | Out-Null
}
New-ItemProperty -LiteralPath $registry -Name CloneTargetGuid -PropertyType String -Value $cloneTargetGuid -Force | Out-Null
[pscustomobject]@{ clone_target_guid = $cloneTargetGuid; applied = $true } | ConvertTo-Json -Compress
