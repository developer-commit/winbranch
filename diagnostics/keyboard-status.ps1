$ErrorActionPreference = 'Stop'

$keyboards = @(
    Get-CimInstance Win32_Keyboard |
        Select-Object Name, Status, PNPDeviceID, NumberOfFunctionKeys
)

$pnpDevices = @(
    Get-PnpDevice -Class Keyboard |
        Select-Object FriendlyName, Status, Problem, InstanceId
)

[pscustomobject]@{
    keyboards = $keyboards
    pnp_devices = $pnpDevices
} | ConvertTo-Json -Depth 5
