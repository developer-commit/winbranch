$ErrorActionPreference = 'Continue'
$services = @(Get-CimInstance Win32_Service | Where-Object Name -in @(
    'wuauserv',
    'TrustedInstaller',
    'BITS'
) | Select-Object Name, State, StartMode, StartName, ProcessId, ExitCode)
$dismOutput = @(& dism.exe /Online /Get-Packages /English 2>&1 | ForEach-Object {
    $_.ToString()
})
$dismExitCode = $LASTEXITCODE
[pscustomobject]@{
    services = $services
    dism_exit_code = $dismExitCode
    dism_tail = @($dismOutput | Select-Object -Last 20)
} | ConvertTo-Json -Compress -Depth 5
