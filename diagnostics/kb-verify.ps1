$ErrorActionPreference = 'Continue'
$hotFixErrors = @()
$hotFix = @(Get-HotFix -Id 'KB5008212' -ErrorAction SilentlyContinue -ErrorVariable +hotFixErrors)
$hotFixSucceeded = $?
$dismOutput = @(& dism.exe /Online /Get-Packages /English 2>&1 | ForEach-Object {
    $_.ToString()
})
$dismExitCode = $LASTEXITCODE
$version = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
[pscustomobject]@{
    hotfix_found = ($hotFix.Count -gt 0)
    hotfix_succeeded = $hotFixSucceeded
    hotfix_errors = @($hotFixErrors | ForEach-Object { $_.ToString() })
    dism_exit_code = $dismExitCode
    package_match = ($dismOutput -match 'KB5008212').Count -gt 0
    build = $version.CurrentBuild
    ubr = $version.UBR
} | ConvertTo-Json -Compress -Depth 4
