$ErrorActionPreference = 'Stop'
$path = Join-Path $env:WINDIR 'Temp\winbranch-large-download-cancel.msu.partial'
$size = if (Test-Path -LiteralPath $path) {
    (Get-Item -LiteralPath $path).Length
} else {
    [int64]0
}
if (Test-Path -LiteralPath $path) {
    Remove-Item -LiteralPath $path -Force
}
[pscustomobject]@{
    path = $path
    removed = -not (Test-Path -LiteralPath $path)
    reclaimed_bytes = $size
} | ConvertTo-Json -Compress
