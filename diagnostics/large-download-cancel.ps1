$ErrorActionPreference = 'Stop'
$uri = 'https://catalog.s.download.windowsupdate.com/d/msdownload/update/software/secu/2021/12/windows10.0-kb5008212-x64_aef75b014bf6a8b9f858533d9dafb07c6f6fb741.msu'
$destination = Join-Path $env:WINDIR 'Temp\winbranch-large-download-cancel.msu.partial'

if (Test-Path -LiteralPath $destination) {
    Remove-Item -LiteralPath $destination -Force
}

$request = [Net.HttpWebRequest]::Create($uri)
$request.AllowAutoRedirect = $true
$request.ReadWriteTimeout = 30000
$request.Timeout = 30000
$response = $request.GetResponse()
$input = $response.GetResponseStream()
$output = [IO.File]::Open($destination, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::Read)
$buffer = New-Object byte[] (1024 * 1024)
$received = [int64]0
$nextReport = [int64](16 * 1024 * 1024)

try {
    Write-Output ("[download] started destination={0} total={1}" -f $destination, $response.ContentLength)
    while (($read = $input.Read($buffer, 0, $buffer.Length)) -gt 0) {
        $output.Write($buffer, 0, $read)
        $received += $read
        # Keep the acceptance window deterministic even when the update CDN
        # and guest filesystem are warm. This still downloads the real file.
        Start-Sleep -Milliseconds 25
        if ($received -ge $nextReport) {
            $percent = if ($response.ContentLength -gt 0) {
                [Math]::Round(($received * 100.0) / $response.ContentLength, 1)
            } else {
                $null
            }
            Write-Output ("[download] bytes={0} total={1} percent={2}" -f $received, $response.ContentLength, $percent)
            $nextReport = $received + (16 * 1024 * 1024)
        }
    }
    $output.Flush()
    Write-Output ("[download] completed bytes={0}" -f $received)
} finally {
    $output.Dispose()
    $input.Dispose()
    $response.Dispose()
}
