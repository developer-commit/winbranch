$ErrorActionPreference = 'Stop'
$ExpectedMac = '080027120212'.Replace(':','').Replace('-','').ToUpperInvariant()
$Adapters = @(Get-CimInstance Win32_NetworkAdapter | Where-Object { $PSItem.MACAddress -and $PSItem.PNPDeviceID -and $PSItem.MACAddress.Replace(':','').Replace('-','').ToUpperInvariant() -eq $ExpectedMac })
if ($Adapters.Count -ne 1) { throw "expected exactly one NIC2 adapter with MAC $ExpectedMac, found $($Adapters.Count)" }
if (-not (Get-Command Get-PnpDeviceProperty -ErrorAction SilentlyContinue)) { throw 'Get-PnpDeviceProperty is required to resolve NIC2 PCI bus parameters' }
$InstanceId = $Adapters[0].PNPDeviceID
$Bus = [uint32](Get-PnpDeviceProperty -InstanceId $InstanceId -KeyName 'DEVPKEY_Device_BusNumber').Data
$Address = [uint32](Get-PnpDeviceProperty -InstanceId $InstanceId -KeyName 'DEVPKEY_Device_Address').Data
$Device = ($Address -shr 16) -band 0xffff
$Function = $Address -band 0xffff
$BusParams = "$Bus.$Device.$Function"
if ($BusParams -notmatch '^\d+\.\d+\.\d+$') { throw "invalid NIC2 PCI busparams: $BusParams" }
Write-Output "WinBranch KDNET NIC2 MAC=$ExpectedMac busparams=$BusParams fixed-point=192.168.240.1:50001"
& bcdedit.exe /debug on
if ($LASTEXITCODE -ne 0) { throw "bcdedit /debug on failed with exit code $LASTEXITCODE" }
& bcdedit.exe /dbgsettings net 'hostip:192.168.240.1' 'port:50001'
if ($LASTEXITCODE -ne 0) { throw "bcdedit /dbgsettings net failed with exit code $LASTEXITCODE" }
& bcdedit.exe /set '{dbgsettings}' busparams $BusParams
if ($LASTEXITCODE -ne 0) { throw "bcdedit busparams failed with exit code $LASTEXITCODE" }
& bcdedit.exe /dbgsettings
if ($LASTEXITCODE -ne 0) { throw "bcdedit /dbgsettings verification failed with exit code $LASTEXITCODE" }
Write-Output 'KDNET changed boot configuration. Use WinBranch branch stop/start; this script intentionally does not reboot.'
