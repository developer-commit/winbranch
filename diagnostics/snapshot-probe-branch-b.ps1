$ErrorActionPreference = 'Stop'
$root = 'C:\WinBranchProbe'
$registry = 'HKLM:\SOFTWARE\WinBranchProbe'
if (-not (Test-Path -LiteralPath (Join-Path $root 'baseline.txt'))) {
    throw 'baseline probe is missing'
}
New-Item -ItemType Directory -Path (Join-Path $root 'Branch-B') -Force | Out-Null
Set-Content -LiteralPath (Join-Path $root 'branch.txt') -Value 'Branch-B' -Encoding UTF8
Set-Content -LiteralPath (Join-Path $root 'Branch-B\only-here.txt') -Value ([guid]::NewGuid().ToString('D')) -Encoding UTF8
if (-not (Test-Path -LiteralPath $registry)) {
    New-Item -Path $registry | Out-Null
}
$baselineId = (Get-Content -LiteralPath (Join-Path $root 'baseline.txt') -Raw).Trim()
New-ItemProperty -LiteralPath $registry -Name BaselineId -PropertyType String -Value $baselineId -Force | Out-Null
New-ItemProperty -LiteralPath $registry -Name CurrentBranch -PropertyType String -Value 'Branch-B' -Force | Out-Null
New-ItemProperty -LiteralPath $registry -Name BranchGuid -PropertyType String -Value ([guid]::NewGuid().ToString('D')) -Force | Out-Null
[pscustomobject]@{ branch = 'Branch-B'; applied = $true } | ConvertTo-Json -Compress
