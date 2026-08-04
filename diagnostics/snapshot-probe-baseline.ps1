$ErrorActionPreference = 'Stop'
$root = 'C:\WinBranchProbe'
$registry = 'HKLM:\SOFTWARE\WinBranchProbe'
New-Item -ItemType Directory -Path $root -Force | Out-Null
New-Item -Path $registry -Force | Out-Null

$baselinePath = Join-Path $root 'baseline.txt'
$createdAtPath = Join-Path $root 'created_at.txt'
if (-not (Test-Path -LiteralPath $baselinePath)) {
    $baselineId = 'BASELINE-' + [guid]::NewGuid().ToString('D')
    $createdAt = [DateTime]::UtcNow.ToString('o')
    Set-Content -LiteralPath $baselinePath -Value $baselineId -Encoding UTF8
    Set-Content -LiteralPath $createdAtPath -Value $createdAt -Encoding UTF8
    New-ItemProperty -LiteralPath $registry -Name BaselineId -PropertyType String -Value $baselineId -Force | Out-Null
    New-ItemProperty -LiteralPath $registry -Name CreatedAt -PropertyType String -Value $createdAt -Force | Out-Null
}

$baselineId = (Get-Content -LiteralPath $baselinePath -Raw).Trim()
$createdAt = (Get-Content -LiteralPath $createdAtPath -Raw).Trim()
[pscustomobject]@{
    baseline_id = $baselineId
    created_at = $createdAt
    baseline_sha256 = (Get-FileHash -LiteralPath $baselinePath -Algorithm SHA256).Hash
} | ConvertTo-Json -Compress
